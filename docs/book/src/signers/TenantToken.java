// Signs a tenant-guard v1 token (Java 11 or later).
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class TenantToken {
    private static final SecureRandom RANDOM = new SecureRandom();

    /** {@code key} is the content of the key file, as bytes, without surrounding whitespace. */
    public static String sign(String tenant, byte[] key, long ttlSeconds, String actor) throws Exception {
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
        byte[] nonce = new byte[12];
        RANDOM.nextBytes(nonce);
        long expiry = System.currentTimeMillis() / 1000 + ttlSeconds;
        String payload = String.join(".", "v1", b64.encodeToString(tenant.getBytes(StandardCharsets.UTF_8)),
            b64.encodeToString(actor.getBytes(StandardCharsets.UTF_8)), Long.toString(expiry), b64.encodeToString(nonce));
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return payload + "." + b64.encodeToString(mac.doFinal(payload.getBytes(StandardCharsets.US_ASCII)));
    }

    // java TenantToken.java <tenant> <key file> [actor]
    public static void main(String[] args) throws Exception {
        byte[] key = Files.readString(Path.of(args[1]), StandardCharsets.ISO_8859_1).strip().getBytes(StandardCharsets.ISO_8859_1);
        System.out.println(sign(args[0], key, 3600, args.length > 2 ? args[2] : ""));
    }
}
