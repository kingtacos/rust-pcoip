// @category PCoIP
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;

/** Read-only evidence export: literal strings -> analyzed xrefs -> functions. */
public class ExportPeerStringRefs extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        File out = new File(args[0]); out.mkdirs();
        Pattern match = Pattern.compile(args[1]);
        Set<Address> selected = new TreeSet<>();
        try (PrintWriter refs = new PrintWriter(new File(out, "string-references.tsv"))) {
            refs.println("string_address\treference_address\tfunction_entry\tstring");
            for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
                if (!block.isInitialized() || block.isExecute() || block.getSize() > 64 * 1024 * 1024) continue;
                byte[] bytes = new byte[(int) block.getSize()];
                currentProgram.getMemory().getBytes(block.getStart(), bytes);
                int start = 0;
                for (int end = 0; end < bytes.length; end++) {
                    if (bytes[end] != 0) continue;
                    int size = end - start;
                    if (size >= 8 && size <= 1024) {
                        String value = new String(bytes, start, size, StandardCharsets.UTF_8);
                        if (match.matcher(value).find()) {
                            Address address = block.getStart().add(start);
                            boolean found = false;
                            for (Reference ref : currentProgram.getReferenceManager().getReferencesTo(address)) {
                                Function fn = getFunctionContaining(ref.getFromAddress());
                                refs.println(address + "\t" + ref.getFromAddress() + "\t" + (fn == null ? "unknown" : fn.getEntryPoint()) + "\t" + value.replace('\n', ' ').replace('\t', ' '));
                                if (fn != null) selected.add(fn.getEntryPoint());
                                found = true;
                            }
                            if (!found) refs.println(address + "\tnone\tunknown\t" + value.replace('\n', ' ').replace('\t', ' '));
                        }
                    }
                    start = end + 1;
                }
            }
        }
        DecompInterface decomp = new DecompInterface(); decomp.openProgram(currentProgram);
        try (PrintWriter index = new PrintWriter(new File(out, "decompiled.tsv"))) {
            for (Address address : selected) {
                Function fn = getFunctionAt(address);
                DecompileResults result = decomp.decompileFunction(fn, 45, monitor);
                String filename = address + ".c";
                try (PrintWriter writer = new PrintWriter(new File(out, filename))) {
                    writer.println("/* Binary: " + currentProgram.getName() + "; entry: " + address + "; symbol: " + fn.getName() + " */");
                    writer.println("/* Recovered pseudocode: validate types and branch behavior before porting. */");
                    if (result.decompileCompleted()) writer.println(result.getDecompiledFunction().getC());
                    else writer.println("/* Failed: " + result.getErrorMessage() + " */");
                }
                index.println(address + "\t" + result.decompileCompleted() + "\t" + filename);
                index.flush();
            }
        } finally { decomp.dispose(); }
        println("Exported " + selected.size() + " functions selected by literal-string references.");
    }
}
