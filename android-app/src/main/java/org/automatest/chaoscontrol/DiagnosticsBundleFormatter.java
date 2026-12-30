package org.automatest.chaoscontrol;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

/**
 * Pure-JDK-17 formatter building the 5-section redacted Chaos Control Diagnostics Bundle.
 * Every dynamic section passes through {@link LogRedactor#scrub(String)} so no PII, IP,
 * PID, token, beacon, or secret can leak into exported bundles.
 */
public final class DiagnosticsBundleFormatter {
    private DiagnosticsBundleFormatter() {}

    public static String formatBundle(
            String appVersion,
            String transportCircuitSnapshot,
            List<String> formattedExitInfos,
            String collapsedAuditLog,
            String commandTraceSummary,
            long generatedAtMs
    ) {
        String version = safeOrFallback(appVersion, "unknown");
        String ts = Instant.ofEpochMilli(generatedAtMs).truncatedTo(ChronoUnit.SECONDS).toString();
        String transport = safeOrFallback(transportCircuitSnapshot, "<none>");
        String audit = safeOrFallback(collapsedAuditLog, "<empty>");
        String trace = safeOrFallback(commandTraceSummary, "<none>");

        StringBuilder sb = new StringBuilder();
        sb.append("Chaos Control Diagnostics Bundle\n");
        sb.append("\n");

        sb.append("=== 1. App & Environment Metadata ===\n");
        sb.append("App Version: ").append(version).append('\n');
        sb.append("Generated At (UTC): ").append(ts).append('\n');
        sb.append("\n");

        sb.append("=== 2. Transport & Circuit Breaker Snapshot ===\n");
        sb.append(transport).append('\n');
        sb.append("\n");

        sb.append("=== 3. Historical Process Exit Info ===\n");
        if (formattedExitInfos == null || formattedExitInfos.isEmpty()) {
            sb.append(ExitInfoFormatter.EMPTY_MESSAGE).append('\n');
        } else {
            for (String line : formattedExitInfos) {
                if (line == null) {
                    continue;
                }
                String scrubbed = LogRedactor.scrub(line);
                if (!scrubbed.isEmpty()) {
                    sb.append(scrubbed).append('\n');
                }
            }
        }
        sb.append("\n");

        sb.append("=== 4. Collapsed Audit Log ===\n");
        sb.append(audit).append('\n');
        sb.append("\n");

        sb.append("=== 5. Recent CommandTrace ===\n");
        sb.append(trace).append('\n');

        return sb.toString();
    }

    private static String safeOrFallback(String raw, String fallback) {
        if (raw == null || raw.trim().isEmpty()) {
            return fallback;
        }
        String scrubbed = LogRedactor.scrub(raw.trim());
        return scrubbed.isEmpty() ? fallback : scrubbed;
    }
}
