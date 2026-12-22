import com.mileworks.security.crypto.Trd1;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;

/**
 * Java 侧互操作工具：用于与 Rust plmsec-crypto 做双向兼容测试。
 *
 * 用法：InteropTool enc <in> <out> <dekHex> [meta]
 *       InteropTool dec <in> <out> <dekHex>
 */
public final class InteropTool {

    public static void main(String[] args) throws Exception {
        if (args.length < 4) {
            System.err.println("usage: enc|dec <in> <out> <dekHex> [meta]");
            System.exit(2);
        }
        String cmd = args[0];
        Path in = Paths.get(args[1]);
        Path out = Paths.get(args[2]);
        byte[] dek = hex(args[3]);

        if ("enc".equals(cmd)) {
            String meta = args.length > 4 ? args[4] : null;
            long len = Files.size(in);
            byte[] sha;
            try (InputStream is = Files.newInputStream(in)) {
                sha = Trd1.sha256(is);
            }
            try (InputStream is = Files.newInputStream(in);
                 OutputStream os = Files.newOutputStream(out)) {
                Trd1.encrypt(is, os, dek, len, sha, meta);
            }
            System.out.println("ok plain=" + len
                    + " cipher=" + Files.size(out)
                    + " sha256=" + hex(sha));
        } else if ("dec".equals(cmd)) {
            long n;
            try (InputStream is = Files.newInputStream(in);
                 OutputStream os = Files.newOutputStream(out)) {
                n = Trd1.decrypt(is, os, dek);
            }
            byte[] sha;
            try (InputStream is = Files.newInputStream(out)) {
                sha = Trd1.sha256(is);
            }
            System.out.println("ok plain=" + n + " sha256=" + hex(sha));
        } else {
            System.err.println("unknown cmd " + cmd);
            System.exit(2);
        }
    }

    private static byte[] hex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) {
            b[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return b;
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    private static byte[] sha256(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    private InteropTool() {
    }
}
