package com.ffsec.signer;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatCode;

class SignerApplicationMainTest {

    @Test
    void mainStartsApplication() {
        assertThatCode(() -> SignerApplication.main(new String[]{
                "--server.port=0", "--spring.jmx.enabled=false"}))
                .doesNotThrowAnyException();
    }
}
