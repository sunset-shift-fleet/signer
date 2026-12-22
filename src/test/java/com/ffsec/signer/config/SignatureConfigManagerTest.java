package com.ffsec.signer.config;

import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SignatureConfigManagerTest {

    private static final byte[] CONTENT = "The quick brown fox jumps over the lazy dog".getBytes(StandardCharsets.UTF_8);

    private static SignatureConfigManager manager(String secret, String alg) throws Exception {
        SignatureConfigManager m = new SignatureConfigManager();
        ReflectionTestUtils.setField(m, "secret", secret);
        ReflectionTestUtils.setField(m, "alg", alg);
        m.init();
        return m;
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    @Test
    void initWithoutSecretThrows() {
        assertThatThrownBy(() -> manager(null, "HmacSHA1"))
                .isInstanceOf(Exception.class)
                .hasMessage("You have to define the symmetric key into the property 'ffsec.signer.secret'");
    }

    @Test
    void unknownOrMissingAlgorithmFallsBackToSha256() throws Exception {
        assertThat(manager("key", null).getAlgorithm()).isEqualTo("HmacSHA256");
        assertThat(manager("key", "nope").getAlgorithm()).isEqualTo("HmacSHA256");
    }

    @Test
    void algorithmIsKeptAsGivenWhenMatchedIgnoringCase() throws Exception {
        assertThat(manager("key", "hmacsha1").getAlgorithm()).isEqualTo("hmacsha1");
        assertThat(manager("key", "HmacSHA512").getAlgorithm()).isEqualTo("HmacSHA512");
    }

    @Test
    void keyIsSecretBytes() throws Exception {
        assertThat(manager("key", null).getMyKey()).isEqualTo("key".getBytes());
    }

    @Test
    void generatesKnownSignatures() throws Exception {
        assertThat(hex(manager("key", null).generateSignature(CONTENT)))
                .isEqualTo("f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8");
        assertThat(hex(manager("key", "HmacSHA1").generateSignature(CONTENT)))
                .isEqualTo("de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9");
        assertThat(hex(manager("key", "HmacMD5").generateSignature(CONTENT)))
                .isEqualTo("80070713463e7749b90c2dc24911e275");
    }

    @Test
    void lowerCaseAlgorithmStillSigns() throws Exception {
        assertThat(hex(manager("key", "hmacsha1").generateSignature(CONTENT)))
                .isEqualTo("de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9");
    }

    @Test
    void unsupportedAlgorithmFieldGivesIOException() throws Exception {
        SignatureConfigManager m = manager("key", null);
        ReflectionTestUtils.setField(m, "algorithm", "NoSuchMac");
        assertThatThrownBy(() -> m.generateSignature(CONTENT))
                .isInstanceOf(IOException.class)
                .hasMessage("Error occured during Mac object creation");
    }

    @Test
    void emptySecretFailsAtSigningTimeWithIllegalArgument() throws Exception {
        SignatureConfigManager m = manager("", null);
        assertThat(m.getMyKey()).isEmpty();
        assertThatThrownBy(() -> m.generateSignature(CONTENT)).isInstanceOf(IllegalArgumentException.class);
    }
}
