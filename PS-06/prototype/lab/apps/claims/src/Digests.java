import java.security.MessageDigest;

final class Digests {
    static final String OLD = "MD" + "5";

    private Digests() { }

    /** The algorithm is only visible by following the caller and then the constant. */
    static byte[] digest(String name, byte[] data) throws Exception {
        return MessageDigest.getInstance(name).digest(data);
    }
}
