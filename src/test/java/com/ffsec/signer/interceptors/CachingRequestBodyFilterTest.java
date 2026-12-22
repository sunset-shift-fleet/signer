package com.ffsec.signer.interceptors;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.util.ContentCachingRequestWrapper;

import javax.servlet.FilterChain;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

class CachingRequestBodyFilterTest {

    @Test
    void wrapsRequestAndPassesResponseThrough() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);

        new CachingRequestBodyFilter().doFilter(request, response, chain);

        ArgumentCaptor<ServletRequest> captor = ArgumentCaptor.forClass(ServletRequest.class);
        verify(chain).doFilter(captor.capture(), any(ServletResponse.class));
        assertThat(captor.getValue()).isInstanceOf(ContentCachingRequestWrapper.class);
        assertThat(((ContentCachingRequestWrapper) captor.getValue()).getRequest()).isSameAs(request);
    }

    @Test
    void nonHttpRequestThrowsClassCast() {
        ServletRequest nonHttp = mock(ServletRequest.class);
        assertThatThrownBy(() -> new CachingRequestBodyFilter()
                .doFilter(nonHttp, new MockHttpServletResponse(), mock(FilterChain.class)))
                .isInstanceOf(ClassCastException.class);
    }
}
