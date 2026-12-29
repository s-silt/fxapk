/*
 * Isolated, read-only DEX input. Only the requested class definitions are
 * translated. No sample class is loaded by the JVM or placed on its class path.
 */
import com.googlecode.d2j.Method;
import com.googlecode.d2j.dex.Dex2jar;
import com.googlecode.d2j.dex.DexExceptionHandler;
import com.googlecode.d2j.node.DexMethodNode;
import com.googlecode.d2j.reader.DexFileReader;
import com.googlecode.d2j.visitors.DexClassVisitor;
import com.googlecode.d2j.visitors.DexFileVisitor;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.objectweb.asm.MethodVisitor;

class DexMethodConvert {
    public static void main(String[] args) throws Exception {
        if (args.length == 0 || args.length > 24 || args.length % 3 != 0) {
            throw new IllegalArgumentException();
        }
        Set<String> all = new HashSet<>();
        long remaining = 128L << 20;
        long output = 32L << 20;
        for (int i = 0; i < args.length; i += 3) {
            Path input = Path.of(args[i]);
            Path names = Path.of(args[i + 1]);
            Path jar = Path.of(args[i + 2]);
            long size = Files.size(input);
            remaining -= size;
            if (size > (32L << 20) || remaining < 0 || Files.size(names) > 131072 || Files.exists(jar)) {
                throw new IllegalArgumentException();
            }
            List<String> allowed = Files.readAllLines(names, StandardCharsets.US_ASCII);
            Set<String> owners = new HashSet<>(allowed);
            if (owners.isEmpty() || owners.size() != allowed.size() || owners.size() > 64) {
                throw new IllegalArgumentException();
            }
            for (String owner : owners) {
                if (owner.length() > 1024 || !owner.matches("L[A-Za-z0-9_$]+(?:/[A-Za-z0-9_$]+)*;")
                        || !all.add(owner) || all.size() > 64) throw new IllegalArgumentException();
            }
            DexFileReader reader = new DexFileReader(input) {
                @Override public void accept(DexFileVisitor raw, int cfg) {
                    super.accept(new DexFileVisitor(raw) {
                        @Override public DexClassVisitor visit(int flags, String name, String parent, String[] ifaces) {
                            return owners.contains(name) ? super.visit(flags, name, parent, ifaces) : null;
                        }
                    }, cfg);
                }
            };
            Dex2jar converter = Dex2jar.from(reader);
            converter.setExceptionHandler(new DexExceptionHandler() {
                public void handleFileException(Exception ex) {
                    throw new IllegalStateException(ex);
                }
                public void handleMethodTranslateException(Method m, DexMethodNode n, MethodVisitor v, Exception ex) {
                    throw new IllegalStateException(ex);
                }
            });
            converter.to(jar);
            output -= Files.size(jar);
            if (output < 0) throw new IllegalStateException();
        }
    }
}
