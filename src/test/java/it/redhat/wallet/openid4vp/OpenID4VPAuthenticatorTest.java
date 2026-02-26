package it.redhat.wallet.openid4vp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.JsonNodeType;
import org.junit.jupiter.api.Test;
import org.keycloak.common.VerificationException;
import org.keycloak.sdjwt.SdJws;
import org.keycloak.sdjwt.SdJwt;
import org.keycloak.sdjwt.SdJwtUtils;
import org.keycloak.sdjwt.vp.SdJwtVP;

import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.StreamSupport;

import static org.junit.jupiter.api.Assertions.*;
import static org.assertj.core.api.Assertions.assertThat;

class OpenID4VPAuthenticatorTest {


    @Test
    void testSDJWTParse() {
        String sdjwt = "eyJ0eXAiOiJzZCtqd3QiLCJhbGciOiJFUzI1NiJ9.eyJpZCI6IjEyMzQiLCJfc2QiOlsiYkRUUnZtNS1Zbi1IRzdjcXBWUjVPVlJJWHNTYUJrNTdKZ2lPcV9qMVZJNCIsImV0M1VmUnlsd1ZyZlhkUEt6Zzc5aGNqRDFJdHpvUTlvQm9YUkd0TW9zRmsiLCJ6V2ZaTlMxOUF0YlJTVGJvN3NKUm4wQlpRdldSZGNob0M3VVphYkZyalk4Il0sIl9zZF9hbGciOiJzaGEtMjU2In0.n27NCtnuwytlBYtUNjgkesDP_7gN7bhaLhWNL4SWT6MaHsOjZ2ZMp987GgQRL6ZkLbJ7Cd3hlePHS84GBXPuvg~WyI1ZWI4Yzg2MjM0MDJjZjJlIiwiZmlyc3RuYW1lIiwiSm9obiJd~WyJjNWMzMWY2ZWYzNTg4MWJjIiwibGFzdG5hbWUiLCJEb2UiXQ~WyJmYTlkYTUzZWJjOTk3OThlIiwic3NuIiwiMTIzLTQ1LTY3ODkiXQ~eyJ0eXAiOiJrYitqd3QiLCJhbGciOiJFUzI1NiJ9.eyJpYXQiOjE3MTAwNjk3MjIsImF1ZCI6ImRpZDpleGFtcGxlOjEyMyIsIm5vbmNlIjoiazh2ZGYwbmQ2Iiwic2RfaGFzaCI6Il8tTmJWSzNmczl3VzNHaDNOUktSNEt1NmZDMUwzN0R2MFFfalBXd0ppRkUifQ.pqw2OB5IA5ya9Mxf60hE3nr2gsJEIoIlnuCa4qIisijHbwg3WzTDFmW2SuNvK_ORN0WU6RoGbJx5uYZh8k4EbA";


        SdJwtVP sdJwtVP = SdJwtVP.of(sdjwt);

        JsonNode payload = sdJwtVP.getIssuerSignedJWT().getPayload();
        assertThat(payload.get("id").asText()).isEqualTo("1234");
        assertThat(payload.get("_sd_alg").asText()).isEqualTo("sha-256");
        assertThat(payload.get("_sd").getNodeType()).isEqualTo(JsonNodeType.ARRAY);
        List<String> sd = StreamSupport.stream(payload.get("_sd").spliterator(), false).map(JsonNode::asText).collect(Collectors.toList());

        sdJwtVP.getClaims().keySet().forEach(k -> {
            assertThat(sd).contains(k);
        });

        // Salt, key and value
        ArrayNode ssn = JsonNodeFactory.instance.arrayNode()
                .add("fa9da53ebc99798e")
                .add("ssn")
                .add("123-45-6789");
        ArrayNode name = JsonNodeFactory.instance.arrayNode()
                .add("5eb8c8623402cf2e")
                .add("firstname")
                .add("John");
        ArrayNode surname = JsonNodeFactory.instance.arrayNode()
                .add("c5c31f6ef35881bc")
                .add("lastname")
                .add("Doe");

        Set<ArrayNode> decodedClaims = sdJwtVP.getDisclosuresString().stream().map(s -> {
            try {
                return SdJwtUtils.decodeDisclosureString(s);
            } catch (VerificationException e) {
                throw new RuntimeException(e);
            }
        }).collect(Collectors.toSet());

        assertThat(decodedClaims).contains(ssn,name,surname);

    }


}