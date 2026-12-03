import java.security.KeyPairGenerator;
import java.security.Signature;

class Signer {
    void initSigning() throws Exception {
        KeyPairGenerator keys = KeyPairGenerator.getInstance("RSA");
        keys.initialize(2048);
        Signature signature = Signature.getInstance("SHA256withRSA");
    }
}
