package it.redhat.wallet.openid4vp;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;

public class OpenID4VPAuthenticatorFactory implements AuthenticatorFactory {

    private final Logger log = LoggerFactory.getLogger(OpenID4VPAuthenticatorFactory.class);
    public static final String PROVIDER_ID = "openid4vp-authenticator";

    AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = new AuthenticationExecutionModel.Requirement[]{AuthenticationExecutionModel.Requirement.REQUIRED, AuthenticationExecutionModel.Requirement.ALTERNATIVE, AuthenticationExecutionModel.Requirement.DISABLED};


    @Override
    public String getDisplayType() {
        return "OpenID4VPAuthenticator";
    }

    @Override
    public String getReferenceCategory() {
        return "";
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES;
    }

    @Override
    public boolean isUserSetupAllowed() {
        return true;
    }

    @Override
    public String getHelpText() {
        return "Custom authenticator for OpenID for Verifiable Presentations (https://openid.net/specs/openid-4-verifiable-presentations-1_0.html)";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return ProviderConfigurationBuilder.create()
                .property()
                .name("OpenID4VPprop")
                .type(ProviderConfigProperty.STRING_TYPE)
                .helpText("OpenID4VP Property")
                .defaultValue("OpenID4VP Property")
                .label("OpenID4VP Property")
                .add()
                .build();
    }

    @Override
    public Authenticator create(KeycloakSession keycloakSession) {
        return new OpenID4VPAuthenticator(keycloakSession);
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
