package com.ffsec.signer.aspect;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SignAspectTest {

    @AfterEach
    void reset() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    void makeHeaderSetsSignAttribute() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        new SignAspect().makeHeader();
        assertThat(request.getAttribute("sign")).isEqualTo("true");
    }

    @Test
    void makeHeaderWithoutRequestContextThrows() {
        assertThatThrownBy(() -> new SignAspect().makeHeader()).isInstanceOf(IllegalStateException.class);
    }
}
