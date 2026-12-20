package org.automatest.chaoscontrol;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-JDK-17 text insertion safety policy and secret/OTP/PAN echo redactor.
 * Zero android.* or org.json.* dependencies for direct JDK 17 compilation and testing.
 */
final class TextInsertPolicy {
    static final String UNKNOWN_NO_RETRY = "UNKNOWN_NO_RETRY";
    static final String STAGE_FOCUS = "focus";
    static final String STAGE_INSERT = "insert";
    static final String STAGE_VERIFY = "verify";
    static final String STAGE_ENTER = "enter";

    static final List<String> PLAN_ORDER = Collections.unmodifiableList(
            Arrays.asList("set_text", "paste", "ime")
    );
    static final List<String> PASTE_FIRST_PLAN = Collections.unmodifiableList(
            Arrays.asList("paste", "set_text", "ime")
    );
    static final List<String> VERIFY_STAGES = Collections.unmodifiableList(
            Arrays.asList(STAGE_FOCUS, STAGE_INSERT, STAGE_VERIFY, STAGE_ENTER)
    );

    private static final Pattern SECRET_TOKEN_RE = Pattern.compile(
            "(?i)(?:"
                    + "bearer\\s+\\S{8,}"
                    + "|\\bbasic\\s+[A-Za-z0-9+/=]{12,}"
                    + "|\\bsk-[A-Za-z0-9_-]{12,}"
                    + "|\\bsk_(?:live|test)_[A-Za-z0-9]{16,}\\b"
                    + "|\\bAKIA[0-9A-Z]{16}\\b"
                    + "|\\bxox[baprs]-[A-Za-z0-9-]{8,}"
                    + "|\\bghp_[A-Za-z0-9]{16,}"
                    + "|\\bgithub_pat_[A-Za-z0-9_]{16,}"
                    + "|\\bAIza[0-9A-Za-z_-]{20,}"
                    + "|\\beyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]*"
                    + "|-----BEGIN[ \\t]++(?:[A-Z0-9-]{1,32}[ \\t]++){0,4}PRIVATE[ \\t]++KEY(?:[ \\t]++BLOCK)?-----[\\s\\S]*?(?:-----END[ \\t]++(?:[A-Z0-9-]{1,32}[ \\t]++){0,4}PRIVATE[ \\t]++KEY(?:[ \\t]++BLOCK)?-----|$)"
                    + "|\\b[a-fA-F0-9]{64}\\b"
                    + ")"
    );
    private static final Pattern PAN_CANDIDATE_RE = Pattern.compile("(?<!\\d)(?:\\d[ -]?){12,18}\\d(?!\\d)");
    private static final Pattern OTP_TOKEN_RE = Pattern.compile("(?<!\\d)\\d{4,8}(?!\\d)");
    private static final Pattern CAMEL_SPLIT_RE = Pattern.compile("([a-z0-9])([A-Z])");
    private static final Pattern HINT_SENSITIVE_RE = Pattern.compile(
            "(?iu)(?:(?:^|[^\\p{L}\\p{N}])(?:"
                    + "pass(?:word|wd|code|phrase)?"
                    + "|pwd|pin|otp|cvv|cvc|ssn|secret|token|mnemonic|iban|pan|2fa|mfa|totp"
                    + "|api[\\s_-]?key|auth(?:orization)?|private[\\s_-]?key"
                    + "|seed(?:[\\s_-]+phrase)?|card(?:[\\s_-]+number)?|account[\\s_-]+number"
                    + "|verification[\\s_-]+code|one[\\s_-]+time[\\s_-]+code"
                    + "|كلمة[\\s_-]+(?:المرور|السر)"
                    + "|(?:رمز|كود)[\\s_-]+(?:التحقق|المرور|الأمان|الامان|أمان)"
                    + "|(?:الرقم|الرمز)[\\s_-]+السري|رقم[\\s_-]+(?:سري|البطاقة)"
                    + "|contrase[ñn]a|clave(?:[\\s_-]+de[\\s_-]+acceso)?"
                    + "|c[oó]digo[\\s_-]+de[\\s_-]+(?:verificaci[oó]n|seguridad)"
                    + "|mot[\\s_-]+de[\\s_-]+passe|code[\\s_-]+(?:de[\\s_-]+v[eé]rification|secret)"
                    + "|num[eé]ro[\\s_-]+de[\\s_-]+carte"
                    + "|passwort|kennwort|geheimzahl|sicherheitscode"
                    + "|best(?:ä|ae)tigungscode|kartennummer"
                    + "|senha|[şs]ifre|parola"
                    + "|пароль|код[\\s_-]+подтверждения|пин[\\s_-]*код"
                    + ")[0-9]*(?:$|[^\\p{L}\\p{N}])"
                    + "|パスワード|暗証番号|認証コード|密码|密碼|验证码|驗證碼|비밀번호|인증번호)"
    );

    private TextInsertPolicy() {
    }

    static boolean canRewrite(boolean isPassword, boolean isEditable) {
        return isEditable && !isPassword;
    }

    static List<String> planMethods(boolean isEditable, boolean preferPaste) {
        if (!isEditable) {
            return Collections.emptyList();
        }
        return preferPaste ? PASTE_FIRST_PLAN : PLAN_ORDER;
    }

    static final class InsertOutcome {
        final boolean ok;
        final boolean committed;
        final String outcome;
        final String stage;
        final String method;
        final String value;
        final String reason;

        InsertOutcome(
                boolean ok,
                boolean committed,
                String outcome,
                String stage,
                String method,
                String value,
                String reason
        ) {
            this.ok = ok;
            this.committed = committed;
            this.outcome = outcome;
            this.stage = stage;
            this.method = method;
            this.value = value;
            this.reason = reason;
        }
    }

    static InsertOutcome evaluatePostInsert(
            boolean insertPerformed,
            boolean canVerify,
            boolean verifiedMatch,
            boolean isPassword,
            String observedAfter,
            String method
    ) {
        String safeMethod = (method == null || method.trim().isEmpty()) ? "none" : method.trim();
        if (!insertPerformed) {
            return new InsertOutcome(false, false, "FAILED", STAGE_INSERT, safeMethod, "", "insert action rejected");
        }
        String redacted = redactEcho(observedAfter, isPassword);
        if (isPassword) {
            return new InsertOutcome(true, true, UNKNOWN_NO_RETRY, STAGE_VERIFY, safeMethod, redacted, "password field verification suppressed");
        }
        if (!canVerify) {
            return new InsertOutcome(false, true, UNKNOWN_NO_RETRY, STAGE_VERIFY, safeMethod, redacted, "post-insert state unreadable; do not retry");
        }
        if (verifiedMatch) {
            return new InsertOutcome(true, true, "VERIFIED", STAGE_VERIFY, safeMethod, redacted, "");
        }
        return new InsertOutcome(false, true, UNKNOWN_NO_RETRY, STAGE_VERIFY, safeMethod, redacted, "post-insert verification did not confirm expected text; do not retry");
    }

    static boolean containsSensitive(String text) {
        if (text == null || text.isEmpty()) {
            return false;
        }
        if (SECRET_TOKEN_RE.matcher(text).find()) {
            return true;
        }
        Matcher panMatcher = PAN_CANDIDATE_RE.matcher(text);
        while (panMatcher.find()) {
            if (isLuhnValidPan(panMatcher.group())) {
                return true;
            }
        }
        return OTP_TOKEN_RE.matcher(text).find();
    }

    static boolean hintLooksSensitive(String hint) {
        if (hint == null) {
            return false;
        }
        String trimmed = hint.trim();
        if (trimmed.isEmpty()) {
            return false;
        }
        String spaced = CAMEL_SPLIT_RE.matcher(trimmed).replaceAll("$1 $2");
        return HINT_SENSITIVE_RE.matcher(spaced).find();
    }

    static String redactEcho(String text, boolean isPassword) {
        if (isPassword) {
            return "[REDACTED_PASSWORD]";
        }
        if (text == null || text.isEmpty()) {
            return "";
        }
        String out = SECRET_TOKEN_RE.matcher(text).replaceAll("[REDACTED_SECRET]");
        out = redactLuhnPans(out);
        out = OTP_TOKEN_RE.matcher(out).replaceAll("[REDACTED_OTP]");
        return out;
    }

    private static String redactLuhnPans(String input) {
        Matcher m = PAN_CANDIDATE_RE.matcher(input);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String candidate = m.group();
            if (isLuhnValidPan(candidate)) {
                m.appendReplacement(sb, "[REDACTED_PAN]");
            } else {
                m.appendReplacement(sb, Matcher.quoteReplacement(candidate));
            }
        }
        m.appendTail(sb);
        return sb.toString();
    }

    static boolean isLuhnValidPan(String raw) {
        if (raw == null) {
            return false;
        }
        int digitCount = 0;
        int sum = 0;
        boolean doubleDigit = false;
        for (int i = raw.length() - 1; i >= 0; i--) {
            char ch = raw.charAt(i);
            if (ch == ' ' || ch == '-') {
                continue;
            }
            if (ch < '0' || ch > '9') {
                return false;
            }
            int d = ch - '0';
            if (doubleDigit) {
                d *= 2;
                if (d > 9) {
                    d -= 9;
                }
            }
            sum += d;
            doubleDigit = !doubleDigit;
            digitCount++;
        }
        return digitCount >= 13 && digitCount <= 19 && (sum % 10 == 0);
    }
}
