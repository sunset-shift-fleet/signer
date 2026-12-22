package com.ffsec.signer.aspect;

import com.ffsec.signer.config.SignatureConfigManager;
import com.ffsec.signer.exception.SignatureVerificationException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.util.ContentCachingRequestWrapper;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SignedAspectTest {

    private SignedAspect aspect;
    private SignatureConfigManager manager;

    @BeforeEach
    void setUp() throws Exception {
        manager = new SignatureConfigManager();
        ReflectionTestUtils.setField(manager, "secret", "key");
        ReflectionTestUtils.invokeMethod(manager, "init");
        aspect = new SignedAspect();
        aspect.signatureConfigManager = manager;
    }

    @AfterEach
    void reset() {
        RequestContextHolder.resetRequestAttributes();
    }

    private MockHttpServletRequest bind(byte[] body, boolean wrap) {
        MockHttpServletRequest raw = new MockHttpServletRequest();
        raw.setContent(body);
        if (wrap) {
            RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(new ContentCachingRequestWrapper(raw)));
        } else {
            RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(raw));
        }
        return raw;
    }

    private static String b64(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private void headers(String name, String value) {
        ServletRequestAttributes attrs = (ServletRequestAttributes) RequestContextHolder.currentRequestAttributes();
        ContentCachingRequestWrapper w = (ContentCachingRequestWrapper) attrs.getRequest();
        ((MockHttpServletRequest) w.getRequest()).addHeader(name, value);
    }

    @Test
    void missingSignatureHeaderIsRejected() {
        bind(bytes("payload"), true);
        assertThatThrownBy(() -> aspect.preHandle())
                .isInstanceOf(SignatureVerificationException.class)
                .hasMessage("The Signature header is not present");
    }

    @Test
    void undecodableSignatureIsRejected() {
        bind(bytes("payload"), true);
        headers("Signature", "***not base64***");
        assertThatThrownBy(() -> aspect.preHandle())
                .isInstanceOf(SignatureVerificationException.class)
                .hasMessage("The supplied signature is not valid");
    }

    @Test
    void validBodySignaturePasses() throws Exception {
        bind(bytes("payload"), true);
        headers("Signature", b64(manager.generateSignature(bytes("payload"))));
        aspect.preHandle();
    }

    @Test
    void wrongBodySignatureIsRejected() throws Exception {
        bind(bytes("payload"), true);
        headers("Signature", b64(manager.generateSignature(bytes("other"))));
        assertThatThrownBy(() -> aspect.preHandle())
                .isInstanceOf(SignatureVerificationException.class)
                .hasMessage("The supplied signature is not valid");
    }

    @Test
    void bodylessRequestUsesSeedHeader() throws Exception {
        bind(new byte[0], true);
        headers("Seed", b64(bytes("seed")));
        headers("Signature", b64(manager.generateSignature(bytes("seed"))));
        aspect.preHandle();
    }

    @Test
    void bodylessRequestWithWrongSeedSignatureIsRejected() throws Exception {
        bind(new byte[0], true);
        headers("Seed", b64(bytes("seed")));
        headers("Signature", b64(manager.generateSignature(bytes("different"))));
        assertThatThrownBy(() -> aspect.preHandle())
                .isInstanceOf(SignatureVerificationException.class)
                .hasMessage("The supplied signature is not valid");
    }

    @Test
    void undecodableSeedIsRejected() throws Exception {
        bind(new byte[0], true);
        headers("Seed", "***");
        headers("Signature", b64(bytes("x")));
        assertThatThrownBy(() -> aspect.preHandle())
                .isInstanceOf(SignatureVerificationException.class)
                .hasMessage("The randomic generated seed can't be decoded");
    }

    @Test
    void missingSeedOnBodylessRequestThrowsNullPointer() {
        bind(new byte[0], true);
        headers("Signature", b64(bytes("x")));
        assertThatThrownBy(() -> aspect.preHandle()).isInstanceOf(NullPointerException.class);
    }

    @Test
    void nonCachingRequestThrowsClassCast() {
        bind(bytes("payload"), false);
        assertThatThrownBy(() -> aspect.preHandle()).isInstanceOf(ClassCastException.class);
    }

    @Test
    void noRequestContextThrowsIllegalState() {
        assertThat(RequestContextHolder.getRequestAttributes()).isNull();
        assertThatThrownBy(() -> aspect.preHandle()).isInstanceOf(IllegalStateException.class);
    }
}
