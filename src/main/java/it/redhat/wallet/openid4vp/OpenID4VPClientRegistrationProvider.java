package it.redhat.wallet.openid4vp;

import org.keycloak.events.EventBuilder;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.clientregistration.ClientRegistrationAuth;
import org.keycloak.services.clientregistration.ClientRegistrationProvider;

public class OpenID4VPClientRegistrationProvider implements ClientRegistrationProvider {

    private RealmModel realm;
    private KeycloakSession session;
    private ClientRegistrationAuth auth;

    public OpenID4VPClientRegistrationProvider(RealmModel realm, KeycloakSession session) {
        this.realm = realm;
        this.session = session;
    }

    @Override
    public void setAuth(ClientRegistrationAuth clientRegistrationAuth) {
        this.auth = clientRegistrationAuth;

    }

    @Override
    public ClientRegistrationAuth getAuth() {
        return auth;
    }

    @Override
    public void setEvent(EventBuilder eventBuilder) {

    }

    @Override
    public EventBuilder getEvent() {
        return null;
    }

    @Override
    public void close() {

    }
}
