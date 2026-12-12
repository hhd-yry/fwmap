"""R10: 从 R9 适配器继续训练。加权读取/引用/结论/逐项理由 + 局部编号排序损失。"""
from pathlib import Path
import os
os.environ.setdefault("HF_HUB_OFFLINE", "1")
import collections
import hashlib
import json
import math
import re
import time
import torch
import torch.nn.functional as F
from .r7_data import BASE, digest, load, save
from .r7_train import encode
from .r10_data import ROOT, load_config, verify
from .backends.qwen import QwenBackend

R9_ROOT = Path("C:/deepseek/fwmap-qwen-r9")


def _analyse(tok, row, cfg):
    """定位助手序列化文本中的字段并赋权；返回 ids/targets/weights/pairs/fields。"""
    ids, targets = encode(tok, row)
    weights = [float(cfg["training"]["weights"]["other_assistant"])] * len(targets)
    fields = ["other"] * len(targets)
    pairs = []
    if "rejected" not in row:
        return ids, targets, weights, pairs, fields
    W = cfg["training"]["weights"]
    replies = [m["content"] for m in row["messages"] if m["role"] == "assistant"]
    base = 0
    for turn, raw in enumerate(replies):
        parsed = json.loads(raw)
        segments = tok(raw, add_special_tokens=False, return_offsets_mapping=True)
        offsets = segments["offset_mapping"]
        assert segments["input_ids"] == [ids[t] for t in targets[base:base + len(offsets)]]
        assert ids[targets[base + len(offsets)]] == tok.convert_tokens_to_ids("<|im_end|>")
        if turn == 0 and row["ignore_first"]:
            for k in range(base, base + len(offsets) + 1):
                weights[k] = float(W["ignored"])
                fields[k] = "masked"
        elif "read" in parsed:
            correct = parsed["read"]
            wrong = row["rejected"][turn]
            assert re.fullmatch("e[1-5]", correct) and re.fullmatch("e[1-5]", wrong)
            # 重新分词整条替代文本，保证偏好只落在首次分歧的单个数字 token。
            alt = tok(raw.replace('"' + correct + '"', '"' + wrong + '"'),
                      add_special_tokens=False)["input_ids"]
            assert len(alt) == len(offsets)
            diff = [i for i, (a, b) in enumerate(zip(segments["input_ids"], alt))
                    if a != b]
            assert len(diff) == 1
            j = diff[0]
            assert tok.decode([alt[j]]) == wrong[-1]
            assert tok.decode([segments["input_ids"][j]]) == correct[-1]
            weights[base + j] = float(W["read_id"])
            fields[base + j] = "read"
            pairs.append((base + j, alt[j]))
        else:
            claim = parsed["claim"]
            start = raw.index(claim, raw.index(":"))
            end = start + len(claim)
            lo, hi = raw.index("["), raw.index("]")
            citations = 0
            for j, (a, b) in enumerate(offsets):
                if a < end and b > start:
                    weights[base + j] = float(W["claim"])
                    fields[base + j] = "claim"
                elif lo < a < hi and raw[a:b].isdigit():
                    weights[base + j] = float(W["citation_id"])
                    fields[base + j] = "citation"
                    citations += 1
            assert citations == len(parsed["citations"])
            if row.get("category") in ("three", "time"):
                reason = parsed["reason"]
                anchor = raw.index('"reason"')
                q = raw.index('"', anchor + 8) + 1
                rend = q + len(reason)
                assert raw[q:rend] == reason
                for j, (a, b) in enumerate(offsets):
                    if a < rend and b > q and fields[base + j] == "other":
                        weights[base + j] = float(W["reason_three_time"])
                        fields[base + j] = "reason"
        base += len(offsets) + 1
    assert base == len(targets)
    assert len(pairs) == len(replies) - 1 - int(row["ignore_first"])
    return ids, targets, weights, pairs, fields


def annotate(tok, row, cfg):
    ids, targets, weights, pairs, _ = _analyse(tok, row, cfg)
    return ids, targets, weights, pairs


def objective(logits, gold, weights, pairs, coefficient):
    """按有效权重归一的交叉熵 + 局部编号排序损失。"""
    loss = F.cross_entropy(logits, gold, reduction="none")
    ce = (loss * weights).sum() / weights.sum()
    if not pairs:
        return ce, ce.new_zeros(())
    index, negative = torch.tensor(pairs, device=logits.device).unbind(1)
    penalty = F.softplus(logits[index, negative] - logits[index, gold[index]]).mean()
    return ce + coefficient * penalty, penalty


def annotation_stats(tok, rows, cfg):
    """训练前必须能解释的数字：分类、字段加权 token、屏蔽动作、长度与预算。"""
    field_tokens = collections.Counter()
    categories = collections.Counter()
    weights = collections.Counter()
    npairs = masked = max_len = max_final = 0
    over = []
    for row in rows:
        ids, targets, ws, pairs, fields = _analyse(tok, row, cfg)
        categories[row.get("category", "replay")] += 1
        npairs += len(pairs)
        max_len = max(max_len, len(ids))
        for w, f in zip(ws, fields):
            field_tokens[f] += 1
            weights[str(w)] += 1
        if row.get("ignore_first"):
            masked += 1
        final = row["messages"][-1]["content"]
        n = len(tok(final, add_special_tokens=False)["input_ids"])
        max_final = max(max_final, n)
        if n > cfg["data"]["max_new_tokens"]:
            over.append(row["id"])
    return dict(categories=dict(categories), field_tokens=dict(field_tokens),
                weight_tokens=dict(weights), preference_pairs=npairs,
                masked_actions=masked, max_length=max_len,
                max_submission_tokens=max_final,
                over_budget=over, n=len(rows))


def _tensor_map(path):
    from safetensors.torch import load_file
    return load_file(str(path))


def compare_adapters(before, after):
    """比较 R9 与 R10 适配器张量：只允许最后八层 112 个张量变化。"""
    a, b = _tensor_map(before), _tensor_map(after)
    if a.keys() != b.keys():
        raise ValueError("适配器张量名不一致")
    changed = [k for k in a if not torch.equal(a[k], b[k])]
    layers = sorted({int(k.split(".layers.")[1].split(".")[0]) for k in changed
                     if ".layers." in k})
    if len(a) != 392 or len(changed) != 112:
        raise ValueError(f"适配器张量变化不符：{len(changed)}/{len(a)}")
    if layers and min(layers) < 20:
        raise ValueError("冻结层张量发生变化：" + repr(layers))
    return dict(total=len(a), changed=len(changed),
                unchanged=len(a) - len(changed), changed_layers=layers)


def load_resume_state(path, freeze):
    """读取并校验断点；已完成步数必须连续。供训练和 CPU 测试共用。"""
    ck = torch.load(path, map_location="cpu", weights_only=True)
    if ck.get("freeze") != freeze:
        raise ValueError("断点冻结摘要不符，拒绝恢复")
    steps = ck.get("steps") or []
    if [s["step"] for s in steps] != list(range(1, len(steps) + 1)):
        raise ValueError("断点步数不连续")
    return ck


def train():
    started = time.time()
    cfg = verify()
    config = load_config()
    r9_meta = load(R9_ROOT / "train-result.json")
    if r9_meta.get("candidate") != config["source_sha256"]["adapter_model.safetensors"]:
        raise ValueError("R9 训练结果与配置来源不符")
    dest = ROOT / "candidate"
    if (ROOT / "train-result.json").exists():
        raise FileExistsError("R10 已完成训练，禁止覆盖候选")
    torch.manual_seed(config["seeds"]["training"])
    backend = QwenBackend(
        dict(name="R9", kind="qwen", base=str(BASE),
             adapter=str(Path(config["source_dir"]))),
        {"models": {"qwen": {"weights_sha256": load(ROOT / "base-sha.json")}}})
    backend.load()
    model, tok = backend.model, backend.tok
    assert backend.identity()["adapter_weight_sha256"] == \
        config["source_sha256"]["adapter_model.safetensors"]
    data = [annotate(tok, row, config) for row in load(ROOT / "train.json")]
    stats = annotation_stats(tok, load(ROOT / "train.json"), config)
    print("annotation", json.dumps(stats, ensure_ascii=False), flush=True)
    expect = config["training"]
    assert stats["preference_pairs"] == expect["expected_rank_pairs"] == 272
    assert stats["field_tokens"]["read"] == expect["expected_rank_pairs"]
    assert stats["field_tokens"]["citation"] == expect["expected_citation_ids_weighted"]
    assert stats["masked_actions"] == expect["expected_masked_actions"] == 8
    assert stats["field_tokens"]["claim"] > 0 and stats["field_tokens"]["reason"] > 0
    assert not stats["over_budget"], stats["over_budget"]
    assert stats["max_length"] <= 1200
    assert len(data) == 128

    model.requires_grad_(False)
    layers = model.config.num_hidden_layers
    params = {}
    for k, p in model.named_parameters():
        m = re.search(r"\.layers\.(\d+)\.", k)
        if m and int(m[1]) >= layers - cfg["train_layers"] and ".lora_" in k:
            p.data = p.data.float()
            p.requires_grad_(True)
            params[k] = p
    assert len(params) == 112 and sum(p.numel() for p in params.values()) == 5767168
    initial = {k: p.detach().clone() for k, p in params.items()}
    model.train()
    model.config.use_cache = False
    model.gradient_checkpointing_enable(
        gradient_checkpointing_kwargs={"use_reentrant": False})
    opt = torch.optim.AdamW(params.values(), lr=cfg["lr"], weight_decay=0.0,
                            foreach=False)
    state = ROOT / "last.pt"
    steps = []
    if state.exists():
        ck = load_resume_state(state, digest(ROOT / "freeze.json"))
        with torch.no_grad():
            for k, p in params.items():
                p.copy_(ck["adapter"][k])
        opt.load_state_dict(ck["optimizer"])
        steps = ck["steps"]
        torch.set_rng_state(ck["cpu"])
        torch.cuda.set_rng_state(ck["cuda"])
        print("resumed", len(steps), flush=True)
        del ck

    def forward(example, probe=False):
        ids, targets, w, pairs = example
        x = torch.tensor([ids], device="cuda")
        positions = torch.tensor(targets, device="cuda")
        logits = model(input_ids=x, use_cache=False,
                       logits_to_keep=positions - 1).logits[0].float()
        gold = x[0, positions]
        if probe:
            return F.cross_entropy(logits, gold).item()
        return objective(logits, gold, torch.tensor(w, device="cuda"),
                         pairs, cfg["preference"])

    batch = cfg["batch"]
    assert len(data) == batch * cfg["steps"]
    for n in range(len(steps), cfg["steps"]):
        now = time.time()
        opt.zero_grad(set_to_none=True)
        total = penalty = 0.0
        for example in data[n * batch:(n + 1) * batch]:
            loss, pref = forward(example)
            (loss / batch).backward()
            total += loss.item() / batch
            penalty += pref.item() / batch
            del loss, pref
        norm = float(torch.nn.utils.clip_grad_norm_(params.values(), 1.0,
                                                    error_if_nonfinite=True))
        if not math.isfinite(total) or norm <= 0:
            raise ArithmeticError("训练步出现非法损失或梯度")
        opt.step()
        torch.cuda.synchronize()
        steps.append(dict(step=n + 1, loss=round(total, 6),
                          ranking=round(penalty, 6), norm=round(norm, 5),
                          seconds=round(time.time() - now, 3),
                          peak_gib=round(torch.cuda.max_memory_allocated() / 2**30, 3)))
        tmp = ROOT / "writing.pt"
        torch.save(dict(adapter={k: p.detach().cpu() for k, p in params.items()},
                        freeze=digest(ROOT / "freeze.json"),
                        optimizer=opt.state_dict(), steps=steps,
                        cpu=torch.get_rng_state(),
                        cuda=torch.cuda.get_rng_state()), tmp)
        tmp.replace(state)
        save(ROOT / "progress.json", steps)
        print(steps[-1], flush=True)
        if (ROOT / "STOP").exists():
            print("STOP：已在安全检查点暂停", flush=True)
            return
    model.eval()
    model.gradient_checkpointing_disable()
    model.config.use_cache = True
    delta = max(float((p.detach() - initial[k]).abs().max())
                for k, p in params.items())
    assert delta > 0 and any(s["ranking"] > 0 for s in steps)
    with torch.inference_mode():
        probe = forward(data[0], True)
    model.save_pretrained(dest, safe_serialization=True)
    tensor_audit = compare_adapters(R9_ROOT / "candidate/adapter_model.safetensors",
                                    dest / "adapter_model.safetensors")
    save(ROOT / "train-result.json", dict(
        source=digest(Path(config["source_dir"]) / "adapter_model.safetensors"),
        source_round="R9",
        source_train_result=digest(Path(config["source_train_result"])),
        candidate=digest(dest / "adapter_model.safetensors"),
        freeze=digest(ROOT / "freeze.json"),
        steps=steps, trainable=sum(p.numel() for p in params.values()),
        layers=layers, max_change=delta, probe_loss=probe,
        weights=stats["field_tokens"], weight_tokens=stats["weight_tokens"],
        preference_pairs=stats["preference_pairs"],
        masked_actions=stats["masked_actions"],
        supervised_tokens=sum(stats["weight_tokens"].values()) - stats["weight_tokens"].get("0", 0),
        max_length=stats["max_length"],
        max_submission_tokens=stats["max_submission_tokens"],
        tensor_audit=tensor_audit, annotation=stats,
        seconds_this_process=round(time.time() - started, 3),
        source_code=digest(Path(__file__))))
    print("Saved", dest, flush=True)


if __name__ == "__main__":
    train()
