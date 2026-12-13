import jadx.api.JadxArgs;
import jadx.api.JadxDecompiler;
import jadx.api.JavaClass;
import java.io.File;
public class ErevosDex {
    public static void main(String[] args) throws Exception {
        JadxArgs options = new JadxArgs();
        options.setThreadsCount(2);
        options.setInputFile(new File(args[0]));
        try (JadxDecompiler reader = new JadxDecompiler(options)) {
            reader.load();
            int size=0;
            for (JavaClass cls : reader.getClasses()) {
                String code=cls.getCode();
                if (size+code.length()>2000000) {System.out.println("// Output limit reached");break;}
                System.out.println(code);
                size+=code.length();
                cls.unload();
            }
        }
    }
}
