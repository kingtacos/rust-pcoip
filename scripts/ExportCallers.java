// @category PCoIP
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import java.io.*;
import java.util.*;
import java.util.regex.Pattern;

/** Read-only evidence export: functions whose names match -> their callers, decompiled. */
public class ExportCallers extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        File out = new File(args[0]); out.mkdirs();
        Pattern match = Pattern.compile(args[1]);
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        Map<Function, Set<String>> callers = new TreeMap<>((a, b) -> a.getEntryPoint().compareTo(b.getEntryPoint()));
        try (PrintWriter list = new PrintWriter(new File(out, "callers.tsv"))) {
            list.println("callee\tcall_address\tcaller_entry\tcaller");
            for (Function callee : currentProgram.getFunctionManager().getFunctions(true)) {
                if (!match.matcher(callee.getName(true)).find()) continue;
                for (Reference ref : currentProgram.getReferenceManager().getReferencesTo(callee.getEntryPoint())) {
                    Function caller = getFunctionContaining(ref.getFromAddress());
                    list.println(callee.getName(true) + "\t" + ref.getFromAddress() + "\t" + (caller == null ? "unknown" : caller.getEntryPoint() + "\t" + caller.getName(true)));
                    if (caller != null) callers.computeIfAbsent(caller, k -> new TreeSet<>()).add(callee.getName(true));
                }
            }
        }
        for (Function caller : callers.keySet()) {
            DecompileResults result = decompiler.decompileFunction(caller, 120, monitor);
            try (PrintWriter file = new PrintWriter(new File(out, caller.getEntryPoint() + ".c"))) {
                file.println("/* Binary: " + currentProgram.getName() + "; entry: " + caller.getEntryPoint() + "; symbol: " + caller.getName(true) + "; calls: " + callers.get(caller) + " */");
                file.println(result.decompileCompleted() ? result.getDecompiledFunction().getC() : "/* decompile failed: " + result.getErrorMessage() + " */");
            }
        }
        println("Exported " + callers.size() + " callers");
    }
}
