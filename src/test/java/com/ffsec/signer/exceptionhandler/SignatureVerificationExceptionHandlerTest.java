package com.ffsec.signer.exceptionhandler;

import com.ffsec.signer.exception.SignatureVerificationException;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import static org.assertj.core.api.Assertions.assertThat;

class SignatureVerificationExceptionHandlerTest {

    @Test
    void exceptionHasMessage() {
        assertThat(new SignatureVerificationException("boom")).hasMessage("boom").isInstanceOf(Exception.class);
        assertThat(new SignatureVerificationException().getMessage()).isNull();
    }

    @Test
    void handlerReturnsUnauthorizedWithMessage() {
        ResponseEntity<String> r = new SignatureVerificationExceptionHandler()
                .handleAllExceptions(new SignatureVerificationException("bad signature"), null);
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(r.getBody()).isEqualTo("bad signature");
    }

    @Test
    void handlerWithoutMessageHasNullBody() {
        ResponseEntity<String> r = new SignatureVerificationExceptionHandler()
                .handleAllExceptions(new SignatureVerificationException(), null);
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(r.getBody()).isNull();
    }
}
