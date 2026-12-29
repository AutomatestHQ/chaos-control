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
                    + "|\\b[a-fA-F0-9]{64}\\b"
                    + ")"
    );
    private static final String PEM_BEGIN_PREFIX = "-----BEGIN";
    private static final String PEM_END_PREFIX = "-----END";
    private static final String PEM_DASHES = "-----";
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

    static boolean isActiveWebViewInputContext(
            boolean hasWebViewContext,
            boolean keyboardVisible,
            boolean hasFocusedInputNode
    ) {
        return hasWebViewContext && keyboardVisible && hasFocusedInputNode;
    }

    static boolean shouldUseSelectAllAndDeleteFallback(
            boolean replaceAll,
            boolean hasEditableTarget,
            boolean hasWebViewContext,
            boolean keyboardVisible,
            boolean hasFocusedInputNode
    ) {
        return shouldUseSelectAllAndDeleteFallback(
                replaceAll, hasEditableTarget, hasWebViewContext, keyboardVisible, hasFocusedInputNode, false);
    }

    static boolean shouldUseSelectAllAndDeleteFallback(
            boolean replaceAll,
            boolean hasEditableTarget,
            boolean hasWebViewContext,
            boolean keyboardVisible,
            boolean hasFocusedInputNode,
            boolean allowBlindWebViewReplace
    ) {
        return replaceAll
                && !hasEditableTarget
                && hasWebViewContext
                && keyboardVisible
                && (hasFocusedInputNode || allowBlindWebViewReplace);
    }

    static boolean isSafeAsciiImeText(String text) {
        if (text == null || text.isEmpty() || text.length() > 256) {
            return false;
        }
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c < 0x21 || c > 0x7E || c == '%') {
                return false;
            }
        }
        return true;
    }

    static String webViewReplaceFallbackDiagnostic(
            boolean replaceAll,
            boolean hasWebViewContext,
            boolean keyInjectAvailable
    ) {
        if (!replaceAll) {
            return "";
        }
        if (!keyInjectAvailable) {
            return "ACTION_SET_TEXT/editable focus unavailable (e.g. CodeMirror 5 hidden 1px textarea in WebView); "
                    + "accessibility fallback cannot inject Ctrl+A/DEL. Retry with Shizuku/ADB backend or send "
                    + "key(ctrl+a) + key(DEL) before inserting text.";
        }
        if (hasWebViewContext) {
            return "No standard editable node holds focus in WebView (e.g. CodeMirror 5 hidden 1px textarea); "
                    + "refusing automatic Ctrl+A/DEL without both an active IME and a focused input node inside WebView. "
                    + "Use ui.paste_text, send key(ctrl+a) + key(DEL) explicitly, or pass allow_blind_webview_replace=true "
                    + "when IME is visible and no sensitive nodes exist.";
        }
        return "No editable field holds focus; refusing blind Ctrl+A/DEL outside an active WebView input context. "
                + "Focus the editor or send key(ctrl+a) + key(DEL) explicitly.";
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
        if (findPemMarker(text, 0, PEM_BEGIN_PREFIX, false) >= 0) {
            return true;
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
        String out = redactPemBlocks(text);
        out = SECRET_TOKEN_RE.matcher(out).replaceAll("[REDACTED_SECRET]");
        out = redactLuhnPans(out);
        out = OTP_TOKEN_RE.matcher(out).replaceAll("[REDACTED_OTP]");
        return out;
    }

    private static boolean isHorizSpace(char ch) {
        return ch == ' ' || ch == '\t';
    }

    private static boolean isPemLabelChar(char ch) {
        return (ch >= 'A' && ch <= 'Z')
                || (ch >= 'a' && ch <= 'z')
                || (ch >= '0' && ch <= '9')
                || ch == '-';
    }

    private static boolean matchesAsciiIgnoreCase(String text, int start, String target) {
        int tLen = target.length();
        if (start + tLen > text.length()) {
            return false;
        }
        for (int i = 0; i < tLen; i++) {
            char a = text.charAt(start + i);
            char b = target.charAt(i);
            if (a != b && Character.toUpperCase(a) != Character.toUpperCase(b)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Linear-time matcher for:
     * prefix + [ \t]+ + ([A-Z0-9-]{1,32}[ \t]+){0,4} + PRIVATE[ \t]+KEY([ \t]+BLOCK)? + -----
     * Returns index right after the marker (exclusive) if matched at {@code pos}, else -1.
     */
    private static int matchPemMarkerAt(String text, int pos, String prefix) {
        int n = text.length();
        if (!matchesAsciiIgnoreCase(text, pos, prefix)) {
            return -1;
        }
        int i = pos + prefix.length();
        int spStart = i;
        while (i < n && isHorizSpace(text.charAt(i))) {
            i++;
        }
        if (i == spStart) {
            return -1;
        }
        int wordCount = 0;
        String[] words = new String[7];
        int afterLastWord = i;
        while (i < n && !text.startsWith(PEM_DASHES, i)) {
            int wStart = i;
            while (i < n && isPemLabelChar(text.charAt(i)) && !text.startsWith(PEM_DASHES, i)) {
                i++;
            }
            int wLen = i - wStart;
            if (wLen == 0 || wLen > 32 || wordCount >= 7) {
                return -1;
            }
            words[wordCount++] = text.substring(wStart, i);
            afterLastWord = i;
            if (text.startsWith(PEM_DASHES, i)) {
                break;
            }
            int gapStart = i;
            while (i < n && isHorizSpace(text.charAt(i))) {
                i++;
            }
            if (i == gapStart) {
                return -1;
            }
        }
        if (afterLastWord + PEM_DASHES.length() > n || !text.startsWith(PEM_DASHES, afterLastWord)) {
            return -1;
        }
        if (wordCount < 2) {
            return -1;
        }
        int keyIdx;
        if ("BLOCK".equalsIgnoreCase(words[wordCount - 1])) {
            if (wordCount < 3) {
                return -1;
            }
            keyIdx = wordCount - 2;
        } else {
            keyIdx = wordCount - 1;
        }
        if (!"KEY".equalsIgnoreCase(words[keyIdx]) || !"PRIVATE".equalsIgnoreCase(words[keyIdx - 1])) {
            return -1;
        }
        int prefixWords = keyIdx - 1;
        if (prefixWords < 0 || prefixWords > 4) {
            return -1;
        }
        return afterLastWord + PEM_DASHES.length();
    }

    private static int findPemMarker(String text, int from, String prefix, boolean returnEnd) {
        int n = text.length();
        int idx = from;
        while (idx < n) {
            int hit = text.indexOf(PEM_DASHES, idx);
            if (hit < 0) {
                return -1;
            }
            int end = matchPemMarkerAt(text, hit, prefix);
            if (end >= 0) {
                return returnEnd ? end : hit;
            }
            if (matchesAsciiIgnoreCase(text, hit, prefix)) {
                idx = hit + prefix.length();
                while (idx < n && isHorizSpace(text.charAt(idx))) {
                    idx++;
                }
            } else {
                idx = hit + 1;
            }
        }
        return -1;
    }

    private static String redactPemBlocks(String text) {
        int start = findPemMarker(text, 0, PEM_BEGIN_PREFIX, false);
        if (start < 0) {
            return text;
        }
        StringBuilder sb = new StringBuilder(text.length());
        int cursor = 0;
        while (start >= 0) {
            sb.append(text, cursor, start);
            sb.append("[REDACTED_SECRET]");
            int headerEnd = matchPemMarkerAt(text, start, PEM_BEGIN_PREFIX);
            int endFooter = findPemMarker(text, headerEnd, PEM_END_PREFIX, true);
            if (endFooter < 0) {
                return sb.toString();
            }
            cursor = endFooter;
            start = findPemMarker(text, cursor, PEM_BEGIN_PREFIX, false);
        }
        sb.append(text, cursor, text.length());
        return sb.toString();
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
