package security.defakto.kafka.spiffe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.Map;
import javax.net.ssl.SSLSession;
import javax.security.sasl.SaslServer;
import javax.security.auth.x500.X500Principal;
import org.apache.kafka.common.security.auth.KafkaPrincipal;
import org.apache.kafka.common.security.auth.PlaintextAuthenticationContext;
import org.apache.kafka.common.security.auth.SaslAuthenticationContext;
import org.apache.kafka.common.security.auth.SecurityProtocol;
import org.apache.kafka.common.security.auth.SslAuthenticationContext;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;

class SpiffeKafkaPrincipalBuilderTest {

  private static final String ID = "spiffe://corp.defakto.security/ns/argo/sa/sensor";

  private final SpiffeKafkaPrincipalBuilder builder = new SpiffeKafkaPrincipalBuilder();

  {
    builder.configure(Map.of(SpiffeKafkaPrincipalBuilder.LISTENERS_CONFIG, "SSL"));
  }

  private static GeneralName uri(String value) {
    return new GeneralName(GeneralName.uniformResourceIdentifier, value);
  }

  private static GeneralName dns(String value) {
    return new GeneralName(GeneralName.dNSName, value);
  }

  private static X509Certificate cert(String dn, GeneralName... sans) throws Exception {
    KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
    gen.initialize(256);
    KeyPair keys = gen.generateKeyPair();
    Date now = new Date();
    JcaX509v3CertificateBuilder b =
        new JcaX509v3CertificateBuilder(
            new X500Principal(dn),
            BigInteger.ONE,
            now,
            new Date(now.getTime() + 3600_000),
            new X500Principal(dn),
            keys.getPublic());
    if (sans.length > 0) {
      b.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(sans));
    }
    return new JcaX509CertificateConverter()
        .getCertificate(b.build(new JcaContentSignerBuilder("SHA256withECDSA").build(keys.getPrivate())));
  }

  /** A session that only knows its peer, which is all the builder asks. */
  private static SSLSession session(X509Certificate cert, X500Principal peer) {
    return (SSLSession)
        Proxy.newProxyInstance(
            SSLSession.class.getClassLoader(),
            new Class<?>[] {SSLSession.class},
            (proxy, method, args) -> {
              switch (method.getName()) {
                case "getPeerCertificates":
                  return new Certificate[] {cert};
                case "getPeerPrincipal":
                  return peer;
                default:
                  throw new UnsupportedOperationException(method.getName());
              }
            });
  }

  private KafkaPrincipal build(String dn, GeneralName... sans) throws Exception {
    return build(builder, "SSL", dn, sans);
  }

  private KafkaPrincipal build(SpiffeKafkaPrincipalBuilder b, String listener, String dn, GeneralName... sans)
      throws Exception {
    X509Certificate cert = cert(dn, sans);
    SSLSession session = session(cert, new X500Principal(dn));
    return b.build(new SslAuthenticationContext(session, InetAddress.getLoopbackAddress(), listener));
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
  void twoSpiffeIdsAreRefused() throws Exception {
    assertThrows(IllegalArgumentException.class, () -> build("CN=x", uri(ID), uri("spiffe://other.example/a")));
  }

  @Test
  void malformedSpiffeIdsAreRefused() throws Exception {
    for (String bad :
        new String[] {
          "spiffe://corp.defakto.security", // a trust domain, not a workload
          "spiffe://corp.defakto.security/", // trailing slash
          "spiffe://corp.defakto.security/a//b", // empty segment
          "spiffe://corp.defakto.security/a/../b", // dot segment
          "spiffe://Corp.Defakto.Security/a", // upper case is not the lower-case ID
          "spiffe://corp.defakto.security:8080/a", // port
          "spiffe://user@corp.defakto.security/a", // user info
          "spiffe://corp.defakto.security/a?x=1", // query
          "spiffe://corp.defakto.security/a#f", // fragment
          "SPIFFE://corp.defakto.security/a", // not the exact lower-case form
          "spiffe:/corp.defakto.security/a"
        }) {
      assertThrows(IllegalArgumentException.class, () -> build("CN=x", uri(bad)), bad);
    }
  }

  @Test
  void spiffeIdOnAnotherListenerIsIgnored() throws Exception {
    // A certificate from a normal TLS listener's CA can carry any SAN, so it must not become a SPIFFE principal.
    assertEquals(new KafkaPrincipal("User", "CN=x"), build(builder, "OTHER-9094", "CN=x", uri(ID)));
  }

  @Test
  void withoutListenersConfiguredNobodyGetsASpiffePrincipal() throws Exception {
    assertEquals(
        new KafkaPrincipal("User", "CN=x"),
        build(new SpiffeKafkaPrincipalBuilder(), "SSL", "CN=x", uri(ID)));
  }

  @Test
  void listenerNamesMatchIgnoringCase() throws Exception {
    SpiffeKafkaPrincipalBuilder b = new SpiffeKafkaPrincipalBuilder();
    b.configure(Map.of(SpiffeKafkaPrincipalBuilder.LISTENERS_CONFIG, "one, Spiffe-9093"));
    assertEquals(new KafkaPrincipal("User", ID), build(b, "SPIFFE-9093", "CN=x", uri(ID)));
  }

  @Test
  void aMappingRuleCannotMakeASubjectLookLikeASpiffeId() throws Exception {
    SpiffeKafkaPrincipalBuilder b = new SpiffeKafkaPrincipalBuilder();
    b.configure(
        Map.of(
            SpiffeKafkaPrincipalBuilder.LISTENERS_CONFIG, "SSL",
            "ssl.principal.mapping.rules", "RULE:^CN=(.*)$/$1/"));
    assertThrows(IllegalArgumentException.class, () -> build(b, "SSL", "CN=spiffe://corp.defakto.security/ns/x"));
    assertEquals(new KafkaPrincipal("User", "plain"), build(b, "SSL", "CN=plain"));
  }

  @Test
  void gssapiIsRefusedWithAClearError() {
    SaslServer server =
        (SaslServer)
            Proxy.newProxyInstance(
                SaslServer.class.getClassLoader(),
                new Class<?>[] {SaslServer.class},
                (proxy, method, args) -> {
                  if (method.getName().equals("getMechanismName")) {
                    return "GSSAPI";
                  }
                  throw new UnsupportedOperationException(method.getName());
                });
    SaslAuthenticationContext context =
        new SaslAuthenticationContext(server, SecurityProtocol.SASL_SSL, InetAddress.getLoopbackAddress(), "SASL");
    IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> builder.build(context));
    assertTrue(e.getMessage().contains("GSSAPI"));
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
    assertTrue(SpiffeKafkaPrincipalBuilder.spiffeUriSans(cert("CN=x")).isEmpty());
  }
}
