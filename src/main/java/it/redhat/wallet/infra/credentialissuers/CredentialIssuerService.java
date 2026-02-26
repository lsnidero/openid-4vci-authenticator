package it.redhat.wallet.infra.credentialissuers;

import it.redhat.wallet.infra.authenticsources.ServicesAPI;
import it.redhat.wallet.infra.valueobjects.Attribute;

import java.util.Set;

public interface CredentialIssuerService {

    Set<Attribute> requestAttributes(ServicesAPI servicesAPI);
}
