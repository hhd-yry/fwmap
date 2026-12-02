// 反编译整个程序里的所有函数（诊断用；输出格式与 DecompileFuncs 一致）。
// 用法：-postScript DecompileAll.java
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class DecompileAll extends GhidraScript {

    @Override
    public void run() throws Exception {
        DecompInterface ifc = new DecompInterface();
        ifc.toggleCCode(true);
        ifc.openProgram(currentProgram);
        int ok = 0, skip = 0;
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext() && !monitor.isCancelled()) {
            Function f = it.next();
            if (f.isThunk()) {
                continue;
            }
            DecompileResults res = ifc.decompileFunction(f, 60, monitor);
            if (!res.decompileCompleted()) {
                skip++;
                continue;
            }
            ok++;
            println("===== " + f.getName() + " @ " + f.getEntryPoint() + " =====");
            for (String line : res.getDecompiledFunction().getC().split("\n")) {
                println("C| " + line);
            }
            println("===== END =====");
        }
        println("SUMMARY decompiled=" + ok + " skipped=" + skip);
        ifc.dispose();
    }
}
