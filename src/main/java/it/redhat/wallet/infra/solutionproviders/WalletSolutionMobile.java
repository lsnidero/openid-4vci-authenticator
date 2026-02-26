package it.redhat.wallet.infra.solutionproviders;

import it.redhat.wallet.infra.credentialissuers.CredentialIssuerService;
import it.redhat.wallet.infra.relyingparties.MobileVerifier;
import it.redhat.wallet.infra.valueobjects.Credentials;

public interface WalletSolutionMobile {

    Credentials receiveCredentials(CredentialIssuerService credentialIssuerService);

    void presentCredentials(MobileVerifier mobileVerifier);
}
