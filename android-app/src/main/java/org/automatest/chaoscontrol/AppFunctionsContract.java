package org.automatest.chaoscontrol;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Pure-JDK-17 additive, opt-in contract for Android API 36+ AppFunctions evaluation.
 * Zero Android SDK or external AAR dependencies; safe under minSdk=31 / targetSdk=35.
 */
public final class AppFunctionsContract {
    public static final String CONTRACT_VERSION = "appfunctions-contract/v1";
    public static final int MIN_API_LEVEL = 36;
    public static final boolean ENABLED_BY_DEFAULT = false;
    public static final String MODE = "additive_opt_in";
    public static final int MAX_APPROVALS = 1;

    private static final Map<String, Object> DESCRIPTOR;

    static {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("contract_version", CONTRACT_VERSION);
        map.put("min_api_level", MIN_API_LEVEL);
        map.put("mode", MODE);
        map.put("default_enabled", ENABLED_BY_DEFAULT);
        map.put("bypasses_owner_policy", false);
        map.put("bypasses_approval_lease", false);
        map.put("max_approvals", MAX_APPROVALS);
        DESCRIPTOR = Collections.unmodifiableMap(map);
    }

    private AppFunctionsContract() {}

    public static boolean isSupported(int sdkInt) {
        return sdkInt >= MIN_API_LEVEL;
    }

    public static boolean isEnabled(boolean ownerOptIn, int sdkInt) {
        return ownerOptIn && isSupported(sdkInt);
    }

    public static Map<String, Object> descriptorMap() {
        return DESCRIPTOR;
    }

    public static void requireDispatchAllowed(
            int sdkInt,
            boolean ownerOptIn,
            boolean ownerPolicyAllowed,
            boolean validApprovalLease,
            int leaseApprovalsUsed) {
        if (!isSupported(sdkInt)) {
            throw new SecurityException("APP_FUNCTIONS_UNSUPPORTED_API: requires SDK >= " + MIN_API_LEVEL);
        }
        if (!ownerOptIn) {
            throw new SecurityException("APP_FUNCTIONS_OPT_IN_REQUIRED");
        }
        if (!ownerPolicyAllowed) {
            throw new SecurityException("APP_FUNCTIONS_OWNER_POLICY_DENIED");
        }
        if (!validApprovalLease) {
            throw new SecurityException("APP_FUNCTIONS_APPROVAL_LEASE_REQUIRED");
        }
        if (leaseApprovalsUsed < 1 || leaseApprovalsUsed > MAX_APPROVALS) {
            throw new SecurityException("APP_FUNCTIONS_APPROVAL_BUDGET_INVALID");
        }
    }
}
