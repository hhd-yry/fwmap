"""Export portable, offline synthetic review results. Never copy a training tree."""
import argparse
import json
import re
from pathlib import Path
from .r7_data import digest, load, save

DEST = Path(__file__).resolve().parents[2] / "experiments" / "archive-review"
UNSAFE = re.compile(r"(?i)[a-z]:[\\/]|\\\\users\\|authorization:|cookie:|password=|gh[pso]_\w+")


def export(root, name):
    output = DEST / name
    public = {}
    files = ["answers.csv", "compare.html", "detail.json", "metrics.json", "audit.json"]
    if name == "r10":
        files.append("config.json")
    for filename in files:
        path = root / "report" / filename
        if UNSAFE.search(path.read_text(encoding="utf-8-sig")):
            raise ValueError("Inspect private fields in " + filename)
        public[filename] = path.read_bytes()
    training = load(root / "train-result.json")
    freeze = load(root / "freeze.json")
    if digest(root / "candidate/adapter_model.safetensors") != training["candidate"]:
        raise ValueError("Unexpected candidate")
    if digest(root / "freeze.json") != training["freeze"]:
        raise ValueError("Unexpected split")
    meta = {k: training[k] for k in ("source", "candidate", "steps", "trainable",
                                      "layers", "probe_loss", "supervised_tokens",
                                      "max_length")}
    meta["plan"] = {k: freeze[k] for k in ("seed", "split", "max_reads",
                                           "max_new_tokens", "batch", "lr",
                                           "train_layers", "gate")}
    meta["data_sha256"] = {Path(k).name: value
                           for k, value in freeze["hashes"].items()
                           if Path(k).name in ("train.json", "cases.json", "keys.json")}
    meta["reload"] = load(root / "evaluation" / name.upper() / "reload.json")
    if name in ("r9", "r10"):
        meta.update(preference_pairs=training["preference_pairs"],
                    token_counts=training["weights"],
                    loss_weights=freeze["weights"],
                    ranking_coefficient=freeze["preference"],
                    training_counts=freeze["counts"])
    if name == "r10":
        meta.update(masked_actions=training["masked_actions"],
                    max_submission_tokens=training["max_submission_tokens"],
                    tensor_audit=training["tensor_audit"],
                    annotation=training["annotation"],
                    source_round=training.get("source_round"))
        ratings = load(root / "evaluation/ratings.json")
        meta["review"] = dict(reviewer=ratings.get("reviewer"),
                              packets=len(ratings.get("grades") or {}),
                              matched_old_packets=ratings.get("matched_old_packets"),
                              blind_sha=ratings.get("blind_sha"))
    if UNSAFE.search(json.dumps(meta, ensure_ascii=False)):
        raise ValueError("Inspect metadata")
    output.mkdir(parents=True, exist_ok=True)
    for filename, content in public.items():
        (output / filename).write_bytes(content)
    save(output / "training.json", meta)
    print(output, len(public) + 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("name", choices=["r7", "r8", "r9", "r10"])
    name = parser.parse_args().name
    export(Path("C:/deepseek/fwmap-qwen-" + name), name)
