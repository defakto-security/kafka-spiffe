package security.defakto.kafka.spiffe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Date;
import javax.net.ssl.SSLSession;
import javax.security.auth.x500.X500Principal;
import org.apache.kafka.common.security.auth.KafkaPrincipal;
import org.apache.kafka.common.security.auth.PlaintextAuthenticationContext;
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
    X509Certificate cert = cert(dn, sans);
    SSLSession session = session(cert, new X500Principal(dn));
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
    assertTrue(SpiffeKafkaPrincipalBuilder.spiffeUriSans(cert("CN=x")).isEmpty());
  }
}
