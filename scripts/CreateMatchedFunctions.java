// @category PCoIP
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import java.util.regex.Pattern;

/** Create bounded named functions from loader-provided symbols without bulk analysis. */
public class CreateMatchedFunctions extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) throw new IllegalArgumentException("Expected one symbol regex");
        Pattern match = Pattern.compile(args[0]);
        SymbolIterator symbols = currentProgram.getSymbolTable().getAllSymbols(true);
        while (symbols.hasNext()) {
            Symbol symbol = symbols.next();
            if (!symbol.isExternal() && match.matcher(symbol.getName()).find()) {
                println(symbol.getAddress() + " " + symbol.getName());
                if (getFunctionAt(symbol.getAddress()) == null) {
                    disassemble(symbol.getAddress());
                    createFunction(symbol.getAddress(), symbol.getName());
                }
            }
        }
    }
}
