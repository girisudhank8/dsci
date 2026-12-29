import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

public class Claims {
    private static final int PORT = 15011;

    // Trap: Cipher.getInstance("DES") was removed last year.
    private static final String NOTE = "Cipher.getInstance(\"DES\") is gone";

    /** The same algorithm as in the Python service "payments", under a different name. */
    static byte[] sign(byte[] claim) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(pair.getPrivate());
        signature.update(Digests.digest(Digests.OLD, claim));
        return signature.sign();
    }

    /** Trap: these groups are for outgoing calls, and this port belongs to someone else. */
    static void callPartner(SSLSocket partner) throws Exception {
        SSLParameters settings = partner.getSSLParameters();
        settings.setNamedGroups(new String[] {"X25519MLKEM768", "x25519"});
        partner.setSSLParameters(settings);
        new Socket().connect(new InetSocketAddress("127.0.0.1", 15001));
    }

    public static void main(String[] args) throws Exception {
        try (ServerSocket server = new ServerSocket(PORT)) {
            server.accept();
        }
    }
}
