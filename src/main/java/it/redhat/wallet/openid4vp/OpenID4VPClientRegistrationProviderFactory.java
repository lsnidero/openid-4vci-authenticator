package it.redhat.wallet.openid4vp;

import org.keycloak.Config;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.services.clientregistration.ClientRegistrationAuth;
import org.keycloak.services.clientregistration.ClientRegistrationProvider;
import org.keycloak.services.clientregistration.ClientRegistrationProviderFactory;

public class OpenID4VPClientRegistrationProviderFactory implements ClientRegistrationProviderFactory {

    public static final String PROVIDER_ID = "openid4vp-client-registration-provider";

    @Override
    public ClientRegistrationProvider create(KeycloakSession session) {
        RealmModel realm = session.getContext().getRealm();
        return new OpenID4VPClientRegistrationProvider(realm, session);
    }

    @Override
    public void init(Config.Scope scope) {

    }

    @Override
    public void postInit(KeycloakSessionFactory keycloakSessionFactory) {

    }

    @Override
    public void close() {

    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
