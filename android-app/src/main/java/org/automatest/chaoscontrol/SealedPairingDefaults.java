package org.automatest.chaoscontrol;

final class SealedPairingDefaults {
    static final String DEFAULT_WS_URL = "";
    static final String DEFAULT_SECRET_HEX = "";
    static final String DEFAULT_E2EE_KEY_HEX = "";
    static final String DEFAULT_DEVICE_NICKNAME = "";
    static final String DEFAULT_DEVICE_SPKI_SHA256 = "";
    static final String DEFAULT_TUNNEL_WS_URL = "";
    static final String DEFAULT_LAN_WS_URL = "";
    static final String DEFAULT_CCB1_BEACON = "";
    static final boolean DEFAULT_CCB1_AUTO_FETCH_ENABLED = true;

    static final String DEFAULT_RELAY_WS_URL = DEFAULT_WS_URL;
    static final String DEFAULT_RELAY_SECRET_HEX = DEFAULT_SECRET_HEX;
    static final String DEFAULT_E2EE_MASTER_KEY_HEX = DEFAULT_E2EE_KEY_HEX;

    private SealedPairingDefaults() {}
}
