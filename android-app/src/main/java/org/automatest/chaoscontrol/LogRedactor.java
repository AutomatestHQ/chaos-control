package org.automatest.chaoscontrol;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-JDK-17 centralized redactor scrubbing secrets, beacons, tunnel subdomains,
 * IPv4/IPv6 addresses, ports, emails, PIDs, home paths, Android IDs/serials, and
 * high-entropy tokens from audit logs, ExitInfo descriptions, and diagnostic bundles.
 * Null-safe, deterministic, and idempotent.
 */
public final class LogRedactor {
    private static final String TRY_CF_SUFFIX = ".trycloudflare" + ".com";
    private static final String TUNNEL_PREFIX = "tunnel#";

    private static final Pattern BEACON_PATTERN = Pattern.compile(
            "\\b(?:CCB1|CHB1)\\.[A-Za-z0-9+/_=-]{4,}"
    );

    private static final Pattern TRY_CF_PATTERN = Pattern.compile(
            "(?i)(?<![A-Za-z0-9#-])([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)" + Pattern.quote(TRY_CF_SUFFIX) + "\\b"
    );

    private static final Pattern NTFY_PATTERN = Pattern.compile(
            "(?i)\\b(ntfy\\.sh/)(?!<topic-redacted>)([^\\s/?#\"',;)\\]}>]+)"
    );

    private static final Pattern AUTH_QUOTED_HEADER_PATTERN = Pattern.compile(
            "(?i)(\"?authorization\"?\\s*[:=]\\s*\"(?:(?:bearer|basic|token|digest)\\s+)?+)(?!<redacted>\")([^\"\\r\\n]+)(?=\")"
    );

    private static final Pattern AUTH_SCHEME_HEADER_PATTERN = Pattern.compile(
            "(?i)(authorization\\s*[:=]\\s*(?:bearer|basic|token)\\s+)(?!<redacted>)[^\\s\"',;)\\]}>]+"
    );

    private static final Pattern AUTH_BARE_HEADER_PATTERN = Pattern.compile(
            "(?i)(authorization\\s*[:=]\\s*(?:digest\\s+)?+)(?!\\s*(?:<redacted>|(?:bearer|basic|token)\\b))[^\\s\\r\\n;\\]}>][^\\r\\n;\\]}>]*"
    );

    private static final Pattern BEARER_PATTERN = Pattern.compile(
            "(?i)\\b(bearer\\s+)(?!<redacted>)[A-Za-z0-9._~+/=-]+"
    );

    private static final Pattern COOKIE_HEADER_PATTERN = Pattern.compile(
            "(?i)(?<![A-Za-z0-9])((?:set-)?cookie[\"']?\\s*[:=]\\s*[\"']?)(?!\\s*<redacted>)[^\\s\\r\\n\"'&\\]}][^\\r\\n\"'&\\]}]*"
    );

    private static final Pattern KV_SECRET_PATTERN = Pattern.compile(
            "(?i)(?<![A-Za-z0-9])(authorization|set-cookie|cookie|access_?token|refresh_?token|id_?token|auth_?token|session_?token|relay_?secret|client_?secret|pairing_?secret|private_?key|signing_?key|e2ee_?key|e2ee_?nonce(?:_?b64)?|api_?key|secret_?hex|sig_?b64|spki_?b64|spki_?sha256|auth_?mac(?:_?hex)?|hmac_?hex|hmac|token|secret|password|passwd|pass|auth|key|android_?id|serial_?no|serialno|serial)([\"']?\\s*[=:]\\s*[\"']?)(?!<redacted>|(?:bearer|basic|token|digest)\\s+<redacted>)([^\"'\\s&,;)\\]}>]+)"
    );

    private static final Pattern JWT_PATTERN = Pattern.compile(
            "\\beyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b"
    );

    private static final Pattern EMAIL_PATTERN = Pattern.compile(
            "(?i)\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b"
    );

    private static final Pattern POSIX_HOME_PATTERN = Pattern.compile(
            "(?i)(/(?:home|Users)/)(?!<redacted-user>)([^/\\s\"',;)\\]}>]+)"
    );

    private static final Pattern WINDOWS_HOME_PATTERN = Pattern.compile(
            "(?i)([A-Za-z]:\\\\+Users\\\\+)(?!<redacted-user>)([^\\\\\\s\"',;)\\]}>]+)"
    );

    private static final String IPV4_QUAD =
            "(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";

    private static final Pattern IPV6_PATTERN = Pattern.compile(
            "(?<![A-Za-z0-9:])"
                    + "(?:"
                    + "(?:[0-9a-fA-F]{1,4}:){6}" + IPV4_QUAD
                    + "|::(?:[0-9a-fA-F]{1,4}:){0,5}" + IPV4_QUAD
                    + "|(?:[0-9a-fA-F]{1,4}:){1,5}:(?:[0-9a-fA-F]{1,4}:){0,4}" + IPV4_QUAD
                    + "|(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"
                    + "|(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}::"
                    + "|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}"
                    + "|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}"
                    + "|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}"
                    + "|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}"
                    + "|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}"
                    + "|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}"
                    + "|::[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6}"
                    + ")"
                    + "(?:%[A-Za-z0-9._-]+)?"
                    + "(?![A-Za-z0-9:]|\\.[0-9])"
    );

    private static final Pattern BRACKETED_IP6_PORT_PATTERN = Pattern.compile(
            "(\\[<ip6>\\]:)(?!<redacted>)\\d{1,5}\\b"
    );

    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "(?<![0-9.])((?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d))\\.((?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d))\\.((?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d))\\.((?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d))(?::(\\d{1,5}))?(?![0-9.])"
    );

    private static final Pattern PORT_PAREN_PATTERN = Pattern.compile(
            "(?i)\\(\\s*port\\s+(?!<redacted>)\\d{1,5}\\s*\\)"
    );

    private static final Pattern PORT_KV_PATTERN = Pattern.compile(
            "(?i)\\b(port\\s*[:=]\\s*)(?!<redacted>)\\d{1,5}\\b"
    );

    private static final Pattern PID_PATTERN = Pattern.compile(
            "(?i)\\b(from\\s+)?pid(?:\\s*[=:]\\s*|\\s+)(?!<redacted>)\\d+\\b"
    );

    private static final Pattern HEX_TOKEN_PATTERN = Pattern.compile(
            "(?<![A-Za-z0-9_])[0-9a-fA-F]{24,}(?![A-Za-z0-9_])"
    );

    private static final Pattern B64_TOKEN_PATTERN = Pattern.compile(
            "(?<![A-Za-z0-9_.-])([A-Za-z0-9+/_-]{22,}={0,2})(?![A-Za-z0-9_.-])"
    );

    private static final Pattern HEX4_PATTERN = Pattern.compile("^[0-9a-f]{4}$");

    private LogRedactor() {}

    /**
     * Redacts sensitive fields and network identifiers from {@code raw}.
     * Returns {@code ""} if {@code raw} is {@code null}.
     */
    public static String scrub(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        String out = raw;

        out = BEACON_PATTERN.matcher(out).replaceAll("<redacted-beacon>");
        out = scrubTryCloudflare(out);
        out = scrubNtfy(out);
        out = AUTH_QUOTED_HEADER_PATTERN.matcher(out).replaceAll("$1<redacted>");
        out = AUTH_SCHEME_HEADER_PATTERN.matcher(out).replaceAll("$1<redacted>");
        out = AUTH_BARE_HEADER_PATTERN.matcher(out).replaceAll("$1<redacted>");
        out = BEARER_PATTERN.matcher(out).replaceAll("$1<redacted>");
        out = COOKIE_HEADER_PATTERN.matcher(out).replaceAll("$1<redacted>");
        out = KV_SECRET_PATTERN.matcher(out).replaceAll("$1$2<redacted>");
        out = JWT_PATTERN.matcher(out).replaceAll("<redacted-jwt>");
        out = EMAIL_PATTERN.matcher(out).replaceAll("<redacted-email>");
        out = POSIX_HOME_PATTERN.matcher(out).replaceAll("$1<redacted-user>");
        out = WINDOWS_HOME_PATTERN.matcher(out).replaceAll("$1<redacted-user>");
        out = IPV6_PATTERN.matcher(out).replaceAll("<ip6>");
        out = BRACKETED_IP6_PORT_PATTERN.matcher(out).replaceAll("$1<redacted>");
        out = scrubIpv4(out);
        out = PORT_PAREN_PATTERN.matcher(out).replaceAll("(port <redacted>)");
        out = PORT_KV_PATTERN.matcher(out).replaceAll("$1<redacted>");
        out = PID_PATTERN.matcher(out).replaceAll("$1pid=<redacted>");
        out = HEX_TOKEN_PATTERN.matcher(out).replaceAll("<redacted>");
        out = scrubHighEntropyTokens(out);

        return out;
    }

    private static String scrubTryCloudflare(String input) {
        Matcher m = TRY_CF_PATTERN.matcher(input);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String sub = m.group(1).toLowerCase(Locale.ROOT);
            int start = m.start();
            if (start >= TUNNEL_PREFIX.length()
                    && input.substring(start - TUNNEL_PREFIX.length(), start).equalsIgnoreCase(TUNNEL_PREFIX)
                    && HEX4_PATTERN.matcher(sub).matches()) {
                m.appendReplacement(sb, Matcher.quoteReplacement(m.group(0)));
                continue;
            }
            String replacement = TUNNEL_PREFIX + sha256Hex4(sub) + TRY_CF_SUFFIX;
            m.appendReplacement(sb, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String scrubNtfy(String input) {
        Matcher m = NTFY_PATTERN.matcher(input);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String topic = m.group(2);
            if ("<topic-redacted>".equals(topic)) {
                m.appendReplacement(sb, Matcher.quoteReplacement(m.group(0)));
            } else {
                m.appendReplacement(sb, Matcher.quoteReplacement(m.group(1) + "<topic-redacted>"));
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String scrubIpv4(String input) {
        Matcher m = IPV4_PATTERN.matcher(input);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            int o0 = Integer.parseInt(m.group(1));
            int o1 = Integer.parseInt(m.group(2));
            String port = m.group(5);
            String label = isLanOrLocalIpv4(o0, o1) ? "<lan-ip>" : "<pub-ip>";
            String replacement = (port != null) ? (label + ":<redacted>") : label;
            m.appendReplacement(sb, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static boolean isLanOrLocalIpv4(int o0, int o1) {
        if (o0 == 10 || o0 == 127) {
            return true;
        }
        if (o0 == 172 && o1 >= 16 && o1 <= 31) {
            return true;
        }
        if (o0 == 192 && o1 == 168) {
            return true;
        }
        return o0 == 169 && o1 == 254;
    }

    private static String scrubHighEntropyTokens(String input) {
        Matcher m = B64_TOKEN_PATTERN.matcher(input);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String cand = m.group(1);
            if (isHighEntropyToken(cand)) {
                m.appendReplacement(sb, "<redacted>");
            } else {
                m.appendReplacement(sb, Matcher.quoteReplacement(cand));
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static boolean isHighEntropyToken(String cand) {
        if (cand.length() < 24) {
            return false;
        }
        boolean hasUpper = false;
        boolean hasLower = false;
        boolean hasDigit = false;
        boolean hasPlus = false;
        boolean hasSlash = false;
        boolean hasEquals = false;
        boolean hasUrlSym = false;
        for (int i = 0; i < cand.length(); i++) {
            char c = cand.charAt(i);
            if (c >= 'A' && c <= 'Z') {
                hasUpper = true;
            } else if (c >= 'a' && c <= 'z') {
                hasLower = true;
            } else if (c >= '0' && c <= '9') {
                hasDigit = true;
            } else if (c == '+') {
                hasPlus = true;
            } else if (c == '/') {
                hasSlash = true;
            } else if (c == '=') {
                hasEquals = true;
            } else if (c == '-' || c == '_') {
                hasUrlSym = true;
            }
        }
        // Avoid clobbering POSIX file paths such as /data/local/tmp/Build2026Abc.
        if (cand.charAt(0) == '/' && !hasPlus && !hasEquals) {
            return false;
        }
        if (hasUpper && hasLower && hasDigit) {
            return true;
        }
        if ((hasPlus || hasEquals) && (hasUpper || hasLower)) {
            return true;
        }
        if (hasSlash && hasUpper && hasLower && hasDigit) {
            return true;
        }
        return (hasUpper || hasLower) && hasDigit && (hasUrlSym || hasEquals)
                && ((hasUpper && hasLower) || cand.length() >= 32);
    }

    private static String sha256Hex4(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(value.getBytes(StandardCharsets.UTF_8));
            return String.format(Locale.ROOT, "%02x%02x", digest[0] & 0xFF, digest[1] & 0xFF);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
