package security.defakto.kafka.spiffe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.net.InetAddress;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import javax.net.ssl.SSLSession;
import javax.security.auth.x500.X500Principal;
import org.apache.kafka.common.security.auth.KafkaPrincipal;
import org.apache.kafka.common.security.auth.PlaintextAuthenticationContext;
import org.apache.kafka.common.security.auth.SslAuthenticationContext;
import org.junit.jupiter.api.Test;

class SpiffeKafkaPrincipalBuilderTest {

  private static final String ID = "spiffe://corp.defakto.security/ns/argo/sa/sensor";

  private final SpiffeKafkaPrincipalBuilder builder = new SpiffeKafkaPrincipalBuilder();

  private static List<?> uri(String value) {
    return Arrays.asList(6, value);
  }

  private static List<?> dns(String value) {
    return Arrays.asList(2, value);
  }

  private KafkaPrincipal build(String dn, List<?>... sans) throws Exception {
    X509Certificate cert = mock(X509Certificate.class);
    Collection<List<?>> list = sans.length == 0 ? null : Arrays.asList(sans);
    when(cert.getSubjectAlternativeNames()).thenReturn(list);
    SSLSession session = mock(SSLSession.class);
    when(session.getPeerCertificates()).thenReturn(new Certificate[] {cert});
    when(session.getPeerPrincipal()).thenReturn(new X500Principal(dn));
    return builder.build(new SslAuthenticationContext(session, InetAddress.getLoopbackAddress(), "SSL"));
  }

  @Test
  void spiffeIdBecomesThePrincipalName() throws Exception {
    assertEquals(new KafkaPrincipal("User", ID), build("CN=ignored", uri(ID)));
  }

  @Test
  void otherSanTypesAreIgnored() throws Exception {
    assertEquals(new KafkaPrincipal("User", ID), build("CN=ignored", dns("a.example"), uri(ID)));
  }

  @Test
  void certificateWithoutSpiffeIdKeepsItsSubject() throws Exception {
    assertEquals(new KafkaPrincipal("User", "CN=corp-kafka,O=io.strimzi"), build("CN=corp-kafka,O=io.strimzi"));
    assertEquals(
        new KafkaPrincipal("User", "CN=corp-kafka,O=io.strimzi"),
        build("CN=corp-kafka,O=io.strimzi", uri("https://example.com/x")));
  }

  @Test
  void twoSpiffeIdsAreDenied() throws Exception {
    assertEquals(KafkaPrincipal.ANONYMOUS, build("CN=x", uri(ID), uri("spiffe://other.example/a")));
  }

  @Test
  void malformedSpiffeIdsAreDenied() throws Exception {
    for (String bad :
        new String[] {
          "spiffe://corp.defakto.security", // no path
          "spiffe://corp.defakto.security/", // empty path is not a workload
          "spiffe://corp.defakto.security:8080/a", // port
          "spiffe://user@corp.defakto.security/a", // user info
          "spiffe://corp.defakto.security/a?x=1", // query
          "spiffe://corp.defakto.security/a#f", // fragment
          "SPIFFE://corp.defakto.security/a", // not the exact lower-case form
          "spiffe:/corp.defakto.security/a"
        }) {
      assertEquals(KafkaPrincipal.ANONYMOUS, build("CN=x", uri(bad)), bad);
    }
  }

  @Test
  void trustDomainWithUnderscoreIsValid() {
    assertTrue(SpiffeKafkaPrincipalBuilder.isValidSpiffeId("spiffe://kafka_demo.example.org/a/b"));
    assertFalse(SpiffeKafkaPrincipalBuilder.isValidSpiffeId("spiffe:///a"));
  }

  @Test
  void otherListenersUseKafkaDefaults() {
    KafkaPrincipal p =
        builder.build(new PlaintextAuthenticationContext(InetAddress.getLoopbackAddress(), "PLAINTEXT"));
    assertEquals(KafkaPrincipal.ANONYMOUS, p);
  }

  @Test
  void principalsSurviveForwarding() {
    KafkaPrincipal p = new KafkaPrincipal("User", ID);
    assertEquals(p, builder.deserialize(builder.serialize(p)));
  }

  @Test
  void parsesNoSans() throws Exception {
    X509Certificate cert = mock(X509Certificate.class);
    when(cert.getSubjectAlternativeNames()).thenReturn(Collections.emptyList());
    assertTrue(SpiffeKafkaPrincipalBuilder.spiffeUriSans(cert).isEmpty());
  }
}
