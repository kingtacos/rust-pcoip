// @category PCoIP
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.Function;
import java.io.*;

/** Focused C-only export for large vectorized codec routines. */
public class ExportLargeFunction extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        int timeout = args.length > 2 ? Integer.parseInt(args[2]) : 55;
        if (timeout < 1 || timeout > 180) throw new IllegalArgumentException("Timeout must be 1..180 seconds");
        File out = new File(args[0]); out.mkdirs();
        Function fn = getFunctionAt(toAddr(args[1]));
        if (fn == null) throw new IllegalArgumentException("No analyzed function at " + args[1]);
        DecompileOptions options = new DecompileOptions();
        options.setMaxPayloadMBytes(128);
        DecompInterface decomp = new DecompInterface();
        decomp.setOptions(options);
        decomp.toggleSyntaxTree(false);
        decomp.toggleCCode(true);
        decomp.openProgram(currentProgram);
        try {
            DecompileResults result = decomp.decompileFunction(fn, timeout, monitor);
            try (PrintWriter writer = new PrintWriter(new File(out, fn.getEntryPoint() + ".c"))) {
                writer.println("/* Binary: " + currentProgram.getName() + "; entry: " + fn.getEntryPoint() + "; symbol: " + fn.getName() + " */");
                writer.println("/* Recovered pseudocode, not executed behavior. C-only export; syntax tree disabled. */");
                if (result.decompileCompleted()) writer.println(result.getDecompiledFunction().getC());
                else writer.println("/* Failed: " + result.getErrorMessage() + " */");
            }
            println("Large-function export completed=" + result.decompileCompleted() + "; " + result.getErrorMessage());
        } finally { decomp.dispose(); }
    }
}
