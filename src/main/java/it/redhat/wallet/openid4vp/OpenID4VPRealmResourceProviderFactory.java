package it.redhat.wallet.openid4vp;

import org.keycloak.Config.Scope;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.services.resource.RealmResourceProviderFactory;

public class OpenID4VPRealmResourceProviderFactory implements RealmResourceProviderFactory {

    public static final String PROVIDER_ID = "openid4vp-realm-resource-provider";

    @Override
    public void close() {
        // TODO Auto-generated method stub

    }

    @Override
    public RealmResourceProvider create(KeycloakSession session) {
        RealmModel realm = session.getContext().getRealm();
        return new OpenID4VPRealmResourceProvider(realm, session);
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public void init(Scope arg0) {
        // TODO Auto-generated method stub

    }

    @Override
    public void postInit(KeycloakSessionFactory arg0) {

    }


}