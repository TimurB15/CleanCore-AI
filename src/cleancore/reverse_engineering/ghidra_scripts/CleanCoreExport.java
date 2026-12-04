// CleanCore AI - Ghidra headless export script (MIT License, original work).
//
// Usage (headless): -postScript CleanCoreExport.java <output.json>
// Exports a small JSON summary: program info, function count, entry points, imported (external)
// functions, and which functions call suspicious Windows APIs. It never modifies the program
// (run with -readOnly) and performs no network or file access other than writing <output.json>.
//@category CleanCore

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.SymbolTable;

public class CleanCoreExport extends GhidraScript {

    private static final int MAX_ITEMS = 500;

    private static final Set<String> SUSPICIOUS = new HashSet<>(Arrays.asList(
        "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx", "WriteProcessMemory",
        "ReadProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx",
        "RtlCreateUserThread", "QueueUserAPC", "NtQueueApcThread", "SetThreadContext", "NtUnmapViewOfSection",
        "ZwUnmapViewOfSection", "OpenProcess", "SetWindowsHookExA", "SetWindowsHookExW",
        "GetAsyncKeyState", "URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenUrlA",
        "InternetOpenUrlW", "InternetReadFile", "WinHttpOpenRequest", "WinExec", "ShellExecuteA",
        "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW", "CreateProcessA", "CreateProcessW",
        "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW", "IsDebuggerPresent",
        "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "CryptEncrypt", "BCryptEncrypt",
        "AdjustTokenPrivileges", "CreateServiceA", "CreateServiceW", "MiniDumpWriteDump"));

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            printerr("CleanCoreExport: missing output path argument");
            return;
        }
        File out = new File(args[0]);

        FunctionManager fm = currentProgram.getFunctionManager();
        SymbolTable st = currentProgram.getSymbolTable();

        List<String> entryPoints = new ArrayList<>();
        AddressIterator eps = st.getExternalEntryPointIterator();
        while (eps.hasNext() && entryPoints.size() < MAX_ITEMS) {
            Address a = eps.next();
            entryPoints.add(a.toString());
        }

        Set<String> externals = new TreeSet<>();
        FunctionIterator extIt = fm.getExternalFunctions();
        while (extIt.hasNext() && externals.size() < MAX_ITEMS * 4) {
            externals.add(extIt.next().getName());
        }

        StringBuilder suspicious = new StringBuilder();
        int suspiciousCount = 0;
        FunctionIterator it = fm.getFunctions(true);
        while (it.hasNext()) {
            if (monitor.isCancelled()) {
                break;
            }
            Function f = it.next();
            if (f.isThunk() || f.isExternal()) {
                continue;
            }
            Set<String> hits = new TreeSet<>();
            for (Function callee : f.getCalledFunctions(monitor)) {
                Function target = callee;
                if (target.isThunk()) {
                    Function thunked = target.getThunkedFunction(true);
                    if (thunked != null) {
                        target = thunked;
                    }
                }
                if (target.isExternal() && SUSPICIOUS.contains(target.getName())) {
                    hits.add(target.getName());
                }
            }
            if (!hits.isEmpty() && suspiciousCount < MAX_ITEMS) {
                if (suspiciousCount > 0) {
                    suspicious.append(",");
                }
                suspicious.append("{\"name\":").append(q(f.getName()))
                    .append(",\"address\":").append(q(f.getEntryPoint().toString()))
                    .append(",\"apis\":").append(list(new ArrayList<>(hits))).append("}");
                suspiciousCount++;
            }
        }

        StringBuilder sb = new StringBuilder();
        sb.append("{");
        sb.append("\"program\":").append(q(currentProgram.getName())).append(",");
        sb.append("\"language\":").append(q(String.valueOf(currentProgram.getLanguageID()))).append(",");
        sb.append("\"compiler\":").append(q(String.valueOf(currentProgram.getCompilerSpec().getCompilerSpecID()))).append(",");
        sb.append("\"image_base\":").append(q(String.valueOf(currentProgram.getImageBase()))).append(",");
        sb.append("\"function_count\":").append(fm.getFunctionCount()).append(",");
        sb.append("\"entry_points\":").append(list(entryPoints)).append(",");
        sb.append("\"external_functions\":").append(list(new ArrayList<>(externals))).append(",");
        sb.append("\"suspicious_functions\":[").append(suspicious).append("]");
        sb.append("}");

        try (Writer w = new OutputStreamWriter(new FileOutputStream(out), StandardCharsets.UTF_8)) {
            w.write(sb.toString());
        }
        println("CleanCoreExport: wrote " + out.getAbsolutePath());
    }

    private static String list(List<String> items) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) {
                sb.append(",");
            }
            sb.append(q(items.get(i)));
        }
        return sb.append("]").toString();
    }

    private static String q(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20 || c > 0x7e) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.append("\"").toString();
    }
}
