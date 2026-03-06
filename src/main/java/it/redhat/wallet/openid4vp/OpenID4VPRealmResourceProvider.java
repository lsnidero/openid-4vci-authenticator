package it.redhat.wallet.openid4vp;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.representations.IDToken;
import org.keycloak.services.resource.RealmResourceProvider;

import java.util.Map;

public class OpenID4VPRealmResourceProvider implements RealmResourceProvider {

    private KeycloakSession session;
    private RealmModel realm;

    public OpenID4VPRealmResourceProvider(RealmModel realm, KeycloakSession session) {
        this.realm = realm;
        this.session = session;
    }

    @Override
    public Object getResource() {
        return this;
    }

    @Override
    public void close() {

    }

    /*
     * Endpoints will be available at the following URL:
     * http://localhost:8080/realms/test-realm/openid4vp-realm-resource-provider/hello
     */

    @GET
    @Path("hello")
    @Produces(MediaType.APPLICATION_JSON)
    public Map<String, String> hello() {
        return Map.of("hello", "test");
    }
}