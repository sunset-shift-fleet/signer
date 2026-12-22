package com.ffsec.signer.config;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class AlgorithmsTest {

    @Test
    void containsIgnoresCase() {
        assertThat(Algorithms.contains("HmacSHA256")).isTrue();
        assertThat(Algorithms.contains("hmacmd5")).isTrue();
        assertThat(Algorithms.contains("HMACSHA512")).isTrue();
        assertThat(Algorithms.contains("SHA256")).isFalse();
        assertThat(Algorithms.contains(null)).isFalse();
    }
}
