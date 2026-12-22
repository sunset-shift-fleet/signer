package com.ffsec.signer.interceptors;

import com.ffsec.signer.config.SignatureConfigManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ClientInterceptorTest {

    private ClientInterceptor interceptor;
    private SignatureConfigManager manager;
    private MockHttpServletRequest servletRequest;
    private MockClientHttpRequest request;
    private ClientHttpRequestExecution execution;
    private ClientHttpResponse response;

    @BeforeEach
    void setUp() throws Exception {
        manager = new SignatureConfigManager();
        ReflectionTestUtils.setField(manager, "secret", "key");
        ReflectionTestUtils.invokeMethod(manager, "init");
        interceptor = new ClientInterceptor();
        interceptor.signatureConfigManager = manager;
        servletRequest = new MockHttpServletRequest();
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(servletRequest));
        request = new MockClientHttpRequest(HttpMethod.POST, new URI("http://localhost/x"));
        execution = mock(ClientHttpRequestExecution.class);
        response = mock(ClientHttpResponse.class);
    }

    @AfterEach
    void reset() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    void unsignedRequestPassesThroughUntouched() throws Exception {
        byte[] body = "abc".getBytes(StandardCharsets.UTF_8);
        when(execution.execute(request, body)).thenReturn(response);

        assertThat(interceptor.intercept(request, body, execution)).isSameAs(response);
        assertThat(request.getHeaders().containsKey("Signature")).isFalse();
        assertThat(request.getHeaders().containsKey("Seed")).isFalse();
    }

    @Test
    void signAttributeOtherThanTrueIsIgnored() throws Exception {
        servletRequest.setAttribute("sign", "false");
        byte[] body = "abc".getBytes(StandardCharsets.UTF_8);
        interceptor.intercept(request, body, execution);
        assertThat(request.getHeaders().containsKey("Signature")).isFalse();
        assertThat(servletRequest.getAttribute("sign")).isEqualTo("false");
    }

    @Test
    void signedRequestWithBodyGetsSignatureHeaderAndAttributeIsRemoved() throws Exception {
        servletRequest.setAttribute("sign", "TRUE");
        byte[] body = "abc".getBytes(StandardCharsets.UTF_8);
        when(execution.execute(request, body)).thenReturn(response);

        assertThat(interceptor.intercept(request, body, execution)).isSameAs(response);

        String expected = Base64.getEncoder().encodeToString(manager.generateSignature(body));
        assertThat(request.getHeaders().get("Signature")).containsExactly(expected);
        assertThat(request.getHeaders().containsKey("Seed")).isFalse();
        assertThat(servletRequest.getAttribute("sign")).isNull();
        verify(execution).execute(request, body);
    }

    @Test
    void signedRequestWithoutBodyGetsSeedAndMatchingSignature() throws Exception {
        servletRequest.setAttribute("sign", "true");
        byte[] body = new byte[0];

        interceptor.intercept(request, body, execution);

        assertThat(request.getHeaders().get("Seed")).hasSize(1);
        assertThat(request.getHeaders().get("Signature")).hasSize(1);
        byte[] seed = Base64.getDecoder().decode(request.getHeaders().getFirst("Seed"));
        assertThat(seed).isNotEmpty();
        String expected = Base64.getEncoder().encodeToString(manager.generateSignature(seed));
        assertThat(request.getHeaders().getFirst("Signature")).isEqualTo(expected);
        verify(execution).execute(request, body);
    }

    @Test
    void withoutRequestContextThrowsIllegalState() {
        RequestContextHolder.resetRequestAttributes();
        assertThatThrownBy(() -> interceptor.intercept(request, new byte[0], execution))
                .isInstanceOf(IllegalStateException.class);
    }
}
