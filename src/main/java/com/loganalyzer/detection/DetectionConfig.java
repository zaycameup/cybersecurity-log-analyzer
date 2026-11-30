package com.loganalyzer.detection;

import java.time.Duration;
import java.util.Objects;

/**
 * Configurable thresholds for security detection rules.
 */
public record DetectionConfig(
        int bruteForceThreshold,
        int multipleAccountThreshold,
        int successAfterFailureThreshold,
        Duration detectionWindow
) {

    public DetectionConfig {

        Objects.requireNonNull(detectionWindow);

        if (bruteForceThreshold < 2) {
            throw new IllegalArgumentException(
                    "Brute-force threshold must be at least two."
            );
        }

        if (multipleAccountThreshold < 2) {
            throw new IllegalArgumentException(
                    "Multiple-account threshold must be at least two."
            );
        }

        if (successAfterFailureThreshold < 1) {
            throw new IllegalArgumentException(
                    "Success-after-failure threshold must be positive."
            );
        }

        if (detectionWindow.isZero()
                || detectionWindow.isNegative()) {

            throw new IllegalArgumentException(
                    "Detection window must be positive."
            );
        }
    }

    public static DetectionConfig defaults() {

        return new DetectionConfig(
                5,
                3,
                1,
                Duration.ofMinutes(5)
        );
    }
}