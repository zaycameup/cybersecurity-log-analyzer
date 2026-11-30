package com.loganalyzer;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

class MainTest {

    @Test
    void testApplicationName() {
        assertEquals(
                "Cybersecurity Log Analyzer",
                Main.getApplicationName()
        );
    }

    @Test
    void testApplicationVersion() {
        assertEquals("0.1.0", Main.getVersion());
    }

    @Test
    void testApplicationStartup() {
        assertDoesNotThrow(() -> Main.main(new String[0]));
    }
}