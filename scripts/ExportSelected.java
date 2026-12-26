// @category PCoIP
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import java.io.*;
import java.util.regex.*;
import java.util.*;
import java.nio.file.*;
import ghidra.program.model.address.Address;
public class ExportSelected extends GhidraScript {
 public void run() throws Exception {
  String[] args=getScriptArgs(); File out=new File(args[0]); out.mkdirs();
  Pattern match=Pattern.compile(args.length>1?args[1]:"(?i)(pcoip_client_(connect|init|exit|disconnect)|BrokerSession|authenticate|handshake|negotiate)");
  if(args.length<2 && currentProgram.getName().startsWith("BrokerClient")) match=Pattern.compile("(?i)(BrokerSession|buildXmlMessageBody|buildXmlBlobContents|createBrokerClient|iPCoIPBrokerRequest.*(encrypt|envelope)|EncryptedDataCache.*(envelope|setSensitive)|AESEngine.*(encrypt|decrypt))");
  if(args.length<2 && currentProgram.getName().startsWith("PCoIPCore")) match=Pattern.compile("(?i)(pcoip_client_(connect|init|exit|disconnect)|connect_indirect|EncodingsNegotiate|H264Codec.*negotiateCapabilities|TIC2Codec.*negotiateCapabilities)");
  Set<Address> selected=new HashSet<>();
  File names=args.length>4?new File(args[4]):null;
  if(names==null) for(File parent=out.getAbsoluteFile();parent!=null;parent=parent.getParentFile()) {
   File candidate=new File(parent,currentProgram.getName()+".demangled.tsv");
   if(candidate.isFile()) { names=candidate; break; }
  }
  if(names!=null && names.isFile()) for(String line:Files.readAllLines(names.toPath())) {
   String[] fields=line.split("\\t",2);
   if(fields.length!=2||!match.matcher(fields[1]).find()) continue;
   Address a=toAddr(fields[0]); selected.add(a);
   if(getFunctionAt(a)==null) { disassemble(a); createFunction(a,null); }
  }
  if(args.length>3) for(String value:args[3].split(",")) { Address a=toAddr(value); for(ghidra.program.model.symbol.Reference ref:currentProgram.getReferenceManager().getReferencesTo(a)) { Function caller=getFunctionContaining(ref.getFromAddress()); if(caller!=null) selected.add(caller.getEntryPoint()); } }
  if(args.length>2) for(String value:args[2].split(",")) { Address a=toAddr(value); selected.add(a); if(getFunctionAt(a)==null) {disassemble(a);createFunction(a,null);} }
  DecompInterface decomp=new DecompInterface(); decomp.openProgram(currentProgram);
  PrintWriter index=new PrintWriter(new File(out,"functions.tsv"));
  PrintWriter manifest=new PrintWriter(new File(out,"decompiled.tsv")); int count=0;
  FunctionIterator it=currentProgram.getFunctionManager().getFunctions(true);
  while(it.hasNext()) {
   Function f=it.next(); String name=f.getName(true);
   index.println(f.getEntryPoint()+"\t"+f.getBody().getNumAddresses()+"\t"+name);
   if(f.isExternal()||f.isThunk()||(!selected.contains(f.getEntryPoint())&&!match.matcher(name).find())) continue;
   DecompileResults r=decomp.decompileFunction(f,45,monitor);
   String filename=f.getEntryPoint()+".c";
   try(PrintWriter w=new PrintWriter(new File(out,filename))) {
    w.println("/* Binary: "+currentProgram.getName()+"; address: "+f.getEntryPoint()+"; symbol: "+name+" */");
    w.println("/* Automatically recovered pseudocode; types and behavior require validation. */");
    if(r.decompileCompleted()) {w.println(r.getDecompiledFunction().getC());count++;}
    else w.println("/* Decompilation failed: "+r.getErrorMessage()+" */");
   }
   manifest.println(f.getEntryPoint()+"\t"+r.decompileCompleted()+"\t"+filename+"\t"+name);manifest.flush();
  }
  index.close();manifest.close();decomp.dispose();println("Exported "+count+" functions to "+out);
 }
}
