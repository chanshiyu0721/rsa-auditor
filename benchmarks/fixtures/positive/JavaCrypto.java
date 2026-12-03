import java.security.KeyPairGenerator;
import java.security.Signature;

class JavaCrypto {
    void choices() throws Exception {
        KeyPairGenerator keygen = KeyPairGenerator.getInstance("RSA");
        keygen.initialize(2048);
        Signature.getInstance("SHA256withRSA");
        KeyPairGenerator.getInstance("ML-KEM-768");
        Signature.getInstance("ML-DSA-65");
        KeyPairGenerator.getInstance("SLH-DSA-SHAKE-192f");
    }
}
