package it.redhat.wallet.openid4vp;

import com.fasterxml.jackson.databind.node.ArrayNode;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.keycloak.TokenVerifier;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.common.VerificationException;
import org.keycloak.crypto.AsymmetricSignatureVerifierContext;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.SignatureVerifierContext;
import org.keycloak.http.simple.SimpleHttp;
import org.keycloak.jose.jwk.JSONWebKeySet;
import org.keycloak.jose.jwk.JWK;
import org.keycloak.jose.jws.JWSInput;
import org.keycloak.jose.jws.JWSInputException;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.representations.IDToken;
import org.keycloak.sdjwt.IssuerSignedJwtVerificationOpts;
import org.keycloak.sdjwt.SdJwt;
import org.keycloak.sdjwt.SdJwtUtils;
import org.keycloak.sdjwt.SdJwtVerificationContext;
import org.keycloak.sdjwt.vp.KeyBindingJwtVerificationOpts;
import org.keycloak.sdjwt.vp.SdJwtVP;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.util.JWKSUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.security.PublicKey;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Custom authenticator based on the specification OpenID for Verifiable Presentations 1.0
 * @see <a href="https://openid.net/specs/openid-4-verifiable-presentations-1_0.html">OpenID 4 VP</a>
 */
public class OpenID4VPAuthenticator implements Authenticator {

    private final Logger log = LoggerFactory.getLogger(OpenID4VPAuthenticator.class);
    private final KeycloakSession session;

    public OpenID4VPAuthenticator(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();

        // 1. Check if we are already waiting for a response
        String status = authSession.getAuthNote("oid4vp_status");

        if (status == null) {
            // --- PHASE 1: INITIATION ---

            // Generate a unique state for this transaction
            String state = UUID.randomUUID().toString();
            authSession.setAuthNote("oid4vp_state", state);
            authSession.setAuthNote("oid4vp_status", "PENDING");

            // Construct the OID4VP Request URI
            // Note: In a real-world scenario, 'client_id' is your Keycloak client or Realm URL
            String clientId = context.getRealm().getName();
            String responseUri = context.getActionUrl(context.getExecution().getId()).toString();

            // This is a simplified OID4VP URI.
            // You'd typically point to a 'request_uri' that hosts the full JSON
            String walletUri = "openid4vp://?client_id=" + clientId +
                    "&response_uri=" + responseUri +
                    "&state=" + state +
                    "&presentation_definition=...";

            // 2. Render the QR Code Page
            Response challenge = context.form()
                    .setAttribute("walletUri", walletUri)
                    .setAttribute("pollUrl", context.getActionUrl(context.getExecution().getId()))
                    .createForm("oid4vp-qr-code.ftl");

            context.forceChallenge(challenge);

        } else if ("PENDING".equals(status)) {
            // --- PHASE 2: POLLING/WAITING ---
            // If the browser refreshes or an AJAX poll hits this, we just show the QR again
            // UNLESS the 'callback' (action) has already updated the status to 'SUCCESS'

            Response challenge = context.form()
                    .setAttribute("status", "Waiting for Wallet...")
                    .createForm("oid4vp-qr-code.ftl");
            context.forceChallenge(challenge);
        }
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
        String vpToken = formData.getFirst("vp_token");
        String state = formData.getFirst("state");

        // 1. Verify State (Session stickiness)
        String expectedState = context.getAuthenticationSession().getAuthNote("oid4vp_state");
        if (state == null || !state.equals(expectedState)) {
            context.failure(AuthenticationFlowError.IDENTITY_PROVIDER_ERROR);
            return;
        }
        // Note: In OID4VP, you usually get the JWKS URI from your config or the request
        String walletJwksUri = "https://wallet-provider.com/.well-known/jwks.json";

        try {
            String email = null;
            if (vpToken.contains("~")) {
                // This is an SD-JWT (Selective Disclosure)
                // You need the Keycloak SD-JWT parser here
                email = parseSdJwt(vpToken, walletJwksUri);
            } else {
                // This is a standard JWT-VC
                // Use the TokenVerifier logic we wrote earlier
                email = parseStandardJwt(vpToken, walletJwksUri);
            }


            // Link to Keycloak User
            UserModel user = context.getSession().users().getUserByEmail(context.getRealm(), email);
            if (user != null) {
                context.setUser(user);
                context.success();
            } else {
                context.failure(AuthenticationFlowError.UNKNOWN_USER);
            }

        } catch (Exception e) {
            // This catches Signature errors, Expired tokens, or Network issues fetching the key
            context.failure(AuthenticationFlowError.INVALID_CREDENTIALS);
        }
    }

    private String parseStandardJwt(String vpToken, String walletJwksUri) throws Exception {
        // 2. Parse the token to see WHO signed it (get the 'kid' or 'iss')
        JWSInput jws = new JWSInput(vpToken);
        String kid = jws.getHeader().getKeyId();

        // 3. Get the Public Key (The "magic" retrieval we discussed)

        PublicKey publicKey = getPublicKeyFromWallet(walletJwksUri, kid, session);

        // 4. Use Keycloak's TokenVerifier to check Signature and Expiry
        TokenVerifier<IDToken> verifier = TokenVerifier.create(vpToken, IDToken.class)
                .publicKey(publicKey)
                .checkRealmUrl(false) // Wallets aren't Keycloak Realms, so skip this check
                .checkTokenType(false) // VCs don't always have 'typ':'ID'
                .verify();

        // 5. Success! Extract the data
        IDToken token = verifier.getToken();

        return (String) token.getOtherClaims().get("email"); // Get VC attribute
    }

    private String parseSdJwt(String vpToken, String walletJwksUri) throws Exception {
        // 1. Get the Public Key from the Wallet (as we did before)
        PublicKey issuerPublicKey = getPublicKeyFromWallet(walletJwksUri, null, session);

        // 2. Parse the SD-JWT
        // Keycloak expects the format: <JWT>~<Disclosure1>~<Disclosure2>~...~<KeyBindingJWT>
        SdJwtVP sdJwtVP = SdJwtVP.of(vpToken);

        AsymmetricSignatureVerifierContext issuerVerificationKey = new AsymmetricSignatureVerifierContext(keyWrapper(walletJwksUri, null, session));

        IssuerSignedJwtVerificationOpts issuerVerificationOpts = IssuerSignedJwtVerificationOpts
                .builder()
                .withValidateIssuedAtClaim(false)
                .withValidateExpirationClaim(false)
                .withValidateNotBeforeClaim(false)
                .build();

        KeyBindingJwtVerificationOpts keyBindingJwtVerificationOpts = KeyBindingJwtVerificationOpts
                .builder()
                .withKeyBindingRequired(false)
                .withValidateNotBeforeClaim(false)
                .withValidateExpirationClaim(false).build();

        // 4. Perform the Verification
        // This checks: 1. Issuer Signature, 2. Hash validity of disclosures
        //SignatureVerifierContext signatureVerifierContext = TestSettings.getInstance().holderVerifierContext

        sdJwtVP.verify(List.of(issuerVerificationKey), issuerVerificationOpts, keyBindingJwtVerificationOpts);

        // 5. Extract the Selective Disclosures
        // sdJwt.getClaims() returns a list of claims that were successfully disclosed
        Set<ArrayNode> decodedClaims = sdJwtVP.getDisclosuresString().stream().map(s -> {
            try {
                return SdJwtUtils.decodeDisclosureString(s);
            } catch (VerificationException e) {
                throw new RuntimeException(e);
            }
        }).collect(Collectors.toSet());

        // QUI va in NPE
        Optional<ArrayNode> email = decodedClaims.stream().filter(node -> {
            return node.get(1).textValue().equals("email");
        }).findFirst();
        // Anche qui NPE a go go
        return email.get().get(2).textValue();

    }

    private PublicKey getPublicKeyFromWallet(String uri, String kid, KeycloakSession session) throws Exception {
        return keyWrapper(uri, kid, session).getCertificate().getPublicKey();
    }

    private KeyWrapper keyWrapper(String uri, String kid, KeycloakSession session) throws IOException {
        JSONWebKeySet jwks = SimpleHttp.create(session).doGet(uri).asJson(JSONWebKeySet.class);
        return JWKSUtils.getKeyWrapper(JWKSUtils.getKeyForUse(jwks, JWK.Use.SIG));
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession keycloakSession, RealmModel realmModel, UserModel userModel) {
        return false;
    }

    @Override
    public void setRequiredActions(KeycloakSession keycloakSession, RealmModel realmModel, UserModel userModel) {

    }

    @Override
    public void close() {

    }
}
