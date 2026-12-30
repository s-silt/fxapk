/*
 * Read-only, narrowly scoped JADX API client for JDK source-file mode.
 * Input paths, method keys and output are local to a disposable staging tree.
 * No APK, DEX or caller-provided class is placed on the JVM class path.
 */
import java.io.File;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.ToolProvider;
import com.sun.source.tree.ClassTree;
import com.sun.source.tree.MethodTree;
import com.sun.source.tree.ThrowTree;
import com.sun.source.tree.TryTree;
import com.sun.source.util.JavacTask;
import com.sun.source.util.TreeScanner;
import jadx.api.DecompilationMode;
import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import jadx.api.JavaMethod;
import jadx.api.utils.CodeUtils;

class JadxMethodReview {
    // Syntax only. Never compile, resolve, process annotations or load sample classes.
    private static String syntax(String text) throws Exception {
        JavaFileObject unit = new SimpleJavaFileObject(URI.create("string:///Review.java"),
                JavaFileObject.Kind.SOURCE) {
            @Override public CharSequence getCharContent(boolean ignore) {
                return "class Review {\n" + text + "\n}\n";
            }
        };
        var compiler = ToolProvider.getSystemJavaCompiler();
        var diagnostics = new DiagnosticCollector<JavaFileObject>();
        int[] count = new int[6];
        try (var fs = compiler.getStandardFileManager(diagnostics, null, StandardCharsets.UTF_8)) {
            var task = (JavacTask) compiler.getTask(null, fs, diagnostics, List.of("-proc:none"), null, List.of(unit));
            for (var parsed : task.parse()) {
                if (parsed.getTypeDecls().size() != 1 || !(parsed.getTypeDecls().get(0) instanceof ClassTree cls)
                        || cls.getMembers().size() != 1 || !(cls.getMembers().get(0) instanceof MethodTree m)
                        || m.getBody() == null || m.getBody().getStatements().isEmpty()) {
                    count[0]++;
                    continue;
                }
                new TreeScanner<Void, Void>() {
                    @Override public Void visitClass(ClassTree t, Void p) { return null; }
                    @Override public Void visitLambdaExpression(com.sun.source.tree.LambdaExpressionTree t, Void p) {
                        return null;
                    }
                    @Override public Void visitTry(TryTree t, Void p) {
                        count[1]++;
                        count[2] += t.getCatches().size();
                        if (t.getFinallyBlock() != null) {
                            count[4]++;
                            if (t.getFinallyBlock().getStatements().isEmpty()) count[5]++;
                        }
                        return super.visitTry(t, p);
                    }
                    @Override public Void visitThrow(ThrowTree t, Void p) {
                        count[3]++;
                        return super.visitThrow(t, p);
                    }
                }.scan(m.getBody(), null);
            }
            for (var d : diagnostics.getDiagnostics()) {
                if (d.getKind() == Diagnostic.Kind.ERROR) count[0]++;
            }
        }
        StringBuilder result = new StringBuilder();
        for (int n : count) result.append(' ').append(n);
        return result.toString();
    }

    private static String sha(byte[] data) throws Exception {
        StringBuilder s = new StringBuilder();
        for (byte b : MessageDigest.getInstance("SHA-256").digest(data)) {
            s.append(String.format("%02x", b & 255));
        }
        return s.toString();
    }

    private static String methodText(JavaClass owner, JavaMethod method) {
        String text = method.getCodeStr();
        if (text == null || text.isBlank()) return text;
        var info = owner.getCodeInfo();
        String code = info.getCodeStr();
        int end = CodeUtils.getMethodEnd(method.getMethodNode(), info);
        int start = end - text.length();
        int cls = owner.getDefPos();
        int def = method.getDefPos();
        if (start < 0 || start > cls || cls >= def || def >= end || !code.startsWith(text, start)) return text;
        int header = code.indexOf('\n', cls);
        if (header <= cls || header >= def || !code.substring(cls, header).stripTrailing().endsWith("{")) return text;
        return code.substring(header + 1, end);
    }

    public static void main(String[] args) throws Exception {
        boolean derived = "DERIVED".equals(args[0]);
        DecompilationMode mode = derived ? DecompilationMode.RESTRUCTURE : DecompilationMode.valueOf(args[0]);
        if (mode != DecompilationMode.RESTRUCTURE && mode != DecompilationMode.SIMPLE) {
            throw new IllegalArgumentException();
        }
        Path out = Path.of(args[1]);
        List<String> targets = Files.readAllLines(Path.of(args[2]), StandardCharsets.US_ASCII);
        if (targets.isEmpty() || targets.size() > 64) {
            throw new IllegalArgumentException();
        }
        List<File> inputs = new ArrayList<>();
        for (int n = 3; n < args.length; n++) inputs.add(new File(args[n]));
        JadxArgs options = new JadxArgs();
        if (derived) options.setUseDxInput(false);
        if (!derived && inputs.size() > 1) options.getPluginOptions().put("dex-input.verify-checksum", "no");
        options.setInputFiles(inputs);
        options.setSkipResources(true);
        options.setShowInconsistentCode(false);
        options.setDecompilationMode(mode);
        options.setInlineAnonymousClasses(false);
        options.setInlineMethods(false);
        options.setAllowInlineKotlinLambda(false);
        options.setMoveInnerClasses(false);
        options.setExtractFinally(false);
        options.setDebugInfo(false);
        options.setUseImports(false);
        options.setReplaceConsts(false);
        options.setRespectBytecodeAccModifiers(true);
        options.setRestoreSwitchOverString(false);
        options.setThreadsCount(1);
        List<String> index = new ArrayList<>();
        int errors;
        int total = 0;
        try (JadxDecompiler jadx = new JadxDecompiler(options)) {
            jadx.load();
            for (int n = 0; n < targets.size(); n++) {
                String descriptor = new String(Base64.getDecoder().decode(targets.get(n)), StandardCharsets.UTF_8);
                String[] parts = descriptor.split(";->", 2);
                String owner = parts[0].substring(1).replace('/', '.');
                JavaClass c = jadx.searchJavaClassByOrigFullName(owner);
                if (c == null || !owner.equals(c.getRawName())) continue;
                c.decompile();
                List<JavaMethod> selected = new ArrayList<>();
                for (JavaMethod m : c.getMethods()) {
                    if (parts[1].equals(m.getMethodNode().getMethodInfo().getShortId())) selected.add(m);
                }
                if (selected.size() != 1 || selected.get(0).getMethodNode().isNoCode()) continue;
                JavaMethod m = selected.get(0);
                String text = methodText(c, m);
                if (text == null || text.isBlank()) continue;
                byte[] body = text.getBytes(StandardCharsets.UTF_8);
                if (body.length > 131072 || total + body.length > 2097152) continue;
                total += body.length;
                String actual = "L" + c.getRawName().replace('.', '/') + ";->"
                    + m.getMethodNode().getMethodInfo().getShortId();
                Files.write(out.resolve(n + ".body"), body, StandardOpenOption.CREATE_NEW);
                index.add(n + " " + sha(actual.getBytes(StandardCharsets.UTF_8)) + " "
                    + (derived ? sha(body) + syntax(text) : m.getMethodNode().getMethodCodeOffset() + " " + sha(body)));
            }
            errors = jadx.getErrorsCount();
        }
        index.add(0, (derived ? "DERIVED" : mode.name()) + " " + errors);
        Files.write(out.resolve("index.txt"), index, StandardCharsets.US_ASCII, StandardOpenOption.CREATE_NEW);
        if (errors != 0) System.exit(3);
        if (index.size() - 1 != targets.size()) System.exit(4);
    }
}
