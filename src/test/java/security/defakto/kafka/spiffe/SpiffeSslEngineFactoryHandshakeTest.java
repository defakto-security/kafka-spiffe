package security.defakto.kafka.spiffe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.workloadapi.X509Source;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import javax.security.auth.x500.X500Principal;
import org.apache.kafka.common.security.auth.KafkaPrincipal;
import org.apache.kafka.common.security.auth.SslAuthenticationContext;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;

/** Real TLS handshakes between two factories, with certificates a fake Workload API hands out. */
class SpiffeSslEngineFactoryHandshakeTest {

  private static final TrustDomain TD = TrustDomain.parse("corp.defakto.security");
  private static final String BROKER_ID = "spiffe://corp.defakto.security/ns/kafka/sa/broker";
  private static final String CLIENT_ID = "spiffe://corp.defakto.security/ns/argo/sa/sensor";

  /** A signing key and its CA certificate. */
  private static final class Ca {
    final KeyPair keys = newKeys();
    final String name;
    final X509Certificate cert;

    Ca(String name) throws Exception {
      this.name = name;
      cert = sign(name, keys.getPublic(), name, keys, true, null);
    }

    X509Svid issue(String spiffeId) throws Exception {
      KeyPair leaf = newKeys();
      X509Certificate c = sign("leaf", leaf.getPublic(), name, keys, false, spiffeId);
      return X509Svid.parseRaw(c.getEncoded(), leaf.getPrivate().getEncoded());
    }
  }

  private static KeyPair newKeys() {
    try {
      KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
      gen.initialize(256);
      return gen.generateKeyPair();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private static X509Certificate sign(
      String subjectCn, PublicKey pub, String issuerCn, KeyPair signer, boolean ca, String uriSan)
      throws Exception {
    Date now = new Date();
    JcaX509v3CertificateBuilder b =
        new JcaX509v3CertificateBuilder(
            new X500Principal("CN=" + issuerCn),
            BigInteger.valueOf(System.nanoTime()),
            new Date(now.getTime() - 60_000),
            new Date(now.getTime() + 3600_000),
            new X500Principal("CN=" + subjectCn),
            pub);
    b.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
    b.addExtension(
        Extension.keyUsage, true, new KeyUsage(ca ? KeyUsage.keyCertSign : KeyUsage.digitalSignature));
    if (uriSan != null) {
      b.addExtension(
          Extension.subjectAlternativeName,
          false,
          new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, uriSan)));
    }
    return new JcaX509CertificateConverter()
        .getCertificate(b.build(new JcaContentSignerBuilder("SHA256withECDSA").build(signer.getPrivate())));
  }

  /** What the Workload API would give a workload: its own SVID and the bundle it trusts. */
  private static X509Source source(X509Svid svid, X509Certificate trusted) {
    X509Bundle bundle = new X509Bundle(TD, Set.of(trusted));
    return new X509Source() {
      @Override
      public X509Svid getX509Svid() {
        return svid;
      }

      @Override
      public X509Bundle getBundleForTrustDomain(TrustDomain td) throws BundleNotFoundException {
        return bundle.getBundleForTrustDomain(td);
      }

      @Override
      public void close() {}
    };
  }

  /** A broker's factory: it takes clients and does not connect out. */
  private static SpiffeSslEngineFactory factory(X509Source source) {
    return factory(source, null);
  }

  /** A client's factory: it trusts the broker IDs it is given. */
  private static SpiffeSslEngineFactory factory(X509Source source, String serverIds) {
    SpiffeSslEngineFactory f = new SpiffeSslEngineFactory(configs -> source);
    // What Kafka passes by default: protocols as a list, and an empty list for cipher suites.
    Map<String, Object> configs = new java.util.HashMap<>();
    configs.put("ssl.enabled.protocols", List.of("TLSv1.2", "TLSv1.3"));
    configs.put("ssl.cipher.suites", List.of());
    if (serverIds != null) {
      configs.put(SpiffeSslEngineFactory.SERVER_IDS_CONFIG, serverIds);
    }
    f.configure(configs);
    return f;
  }

  private static SpiffeKafkaPrincipalBuilder principalBuilder() {
    SpiffeKafkaPrincipalBuilder b = new SpiffeKafkaPrincipalBuilder();
    b.configure(Map.of(SpiffeKafkaPrincipalBuilder.LISTENERS_CONFIG, "SPIFFE-9093"));
    return b;
  }

  @Test
  void clientWithATrustedSvidIsNamedByItsSpiffeId() throws Exception {
    Ca ca = new Ca("workload-ca");
    SSLEngine server = factory(source(ca.issue(BROKER_ID), ca.cert)).createServerSslEngine("broker", 9093);
    SSLEngine client = factory(source(ca.issue(CLIENT_ID), ca.cert), BROKER_ID).createClientSslEngine("broker", 9093, null);

    handshake(client, server);

    KafkaPrincipal principal =
        principalBuilder()
            .build(new SslAuthenticationContext(server.getSession(), InetAddress.getLoopbackAddress(), "SPIFFE-9093"));
    assertEquals(new KafkaPrincipal("User", CLIENT_ID), principal);
    assertTrue(done(client) && done(server));
  }

  @Test
  void clientWithAnSvidFromAnotherCaIsRefused() throws Exception {
    Ca ours = new Ca("workload-ca");
    Ca other = new Ca("other-ca");
    SSLEngine server = factory(source(ours.issue(BROKER_ID), ours.cert)).createServerSslEngine("broker", 9093);
    // The client trusts the broker's CA but presents a certificate the broker does not trust.
    SSLEngine client =
        factory(source(other.issue(CLIENT_ID), ours.cert), BROKER_ID).createClientSslEngine("broker", 9093, null);

    assertThrows(SSLException.class, () -> handshake(client, server));
  }

  @Test
  void clientWithNoCertificateIsRefused() throws Exception {
    Ca ca = new Ca("workload-ca");
    SSLEngine server = factory(source(ca.issue(BROKER_ID), ca.cert)).createServerSslEngine("broker", 9093);
    SSLContext plain = SSLContext.getInstance("TLS");
    plain.init(null, new TrustManager[] {new TrustAll()}, null);
    SSLEngine client = plain.createSSLEngine("broker", 9093);
    client.setUseClientMode(true);

    assertThrows(SSLException.class, () -> handshake(client, server));
  }

  @Test
  void brokerWithAnSvidFromAnotherCaIsRefusedByTheClient() throws Exception {
    Ca ours = new Ca("workload-ca");
    Ca other = new Ca("other-ca");
    // The broker's certificate comes from the other CA, but the broker trusts our CA. So the broker
    // accepts the client, and only the client's check of the broker certificate can refuse.
    SSLEngine server = factory(source(other.issue(BROKER_ID), ours.cert)).createServerSslEngine("broker", 9093);
    SSLEngine client =
        factory(source(ours.issue(CLIENT_ID), ours.cert), BROKER_ID).createClientSslEngine("broker", 9093, null);

    assertThrows(SSLException.class, () -> handshake(client, server));
  }

  @Test
  void clientRefusesATrustedSvidThatIsNotABroker() throws Exception {
    Ca ca = new Ca("workload-ca");
    // Same CA, valid SVID, but not the broker's ID: an unrelated workload posing as the broker.
    SSLEngine server =
        factory(source(ca.issue("spiffe://corp.defakto.security/ns/other/sa/imposter"), ca.cert))
            .createServerSslEngine("broker", 9093);
    SSLEngine client = factory(source(ca.issue(CLIENT_ID), ca.cert), BROKER_ID).createClientSslEngine("broker", 9093, null);

    assertThrows(SSLException.class, () -> handshake(client, server));
  }

  @Test
  void withoutServerIdsTheFactoryDoesNotConnectOut() throws Exception {
    Ca ca = new Ca("workload-ca");
    SpiffeSslEngineFactory f = factory(source(ca.issue(BROKER_ID), ca.cert));
    assertThrows(IllegalStateException.class, () -> f.createClientSslEngine("broker", 9093, null));
  }

  @Test
  void tls13IsNegotiatedByDefault() throws Exception {
    Ca ca = new Ca("workload-ca");
    SSLEngine server = factory(source(ca.issue(BROKER_ID), ca.cert)).createServerSslEngine("broker", 9093);
    SSLEngine client = factory(source(ca.issue(CLIENT_ID), ca.cert), BROKER_ID).createClientSslEngine("broker", 9093, null);

    handshake(client, server);

    assertEquals("TLSv1.3", server.getSession().getProtocol());
  }

  private static final class TrustAll implements X509TrustManager {
    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType) {}

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType) {}

    @Override
    public X509Certificate[] getAcceptedIssuers() {
      return new X509Certificate[0];
    }
  }

  /** Runs both sides until neither has handshake work left. Throws what a failed handshake throws. */
  private static void handshake(SSLEngine client, SSLEngine server) throws Exception {
    int size = Math.max(client.getSession().getPacketBufferSize(), server.getSession().getPacketBufferSize());
    ByteBuffer c2s = ByteBuffer.allocate(size * 4);
    ByteBuffer s2c = ByteBuffer.allocate(size * 4);
    client.beginHandshake();
    server.beginHandshake();
    for (int i = 0; i < 100; i++) {
      pump(client, c2s, s2c);
      pump(server, s2c, c2s);
      if (done(client) && done(server) && c2s.position() == 0 && s2c.position() == 0) {
        return;
      }
    }
    throw new IllegalStateException("handshake did not finish");
  }

  private static boolean done(SSLEngine e) {
    return e.getHandshakeStatus() == SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING;
  }

  /** One side's turn: send what it has, read what the peer sent. */
  private static void pump(SSLEngine engine, ByteBuffer out, ByteBuffer in) throws SSLException {
    ByteBuffer app = ByteBuffer.allocate(engine.getSession().getApplicationBufferSize());
    ByteBuffer none = ByteBuffer.allocate(0);
    in.flip();
    try {
      for (int guard = 0; guard < 100; guard++) {
        SSLEngineResult.HandshakeStatus status = engine.getHandshakeStatus();
        if (status == SSLEngineResult.HandshakeStatus.NEED_TASK) {
          Runnable task;
          while ((task = engine.getDelegatedTask()) != null) {
            task.run();
          }
        } else if (status == SSLEngineResult.HandshakeStatus.NEED_WRAP) {
          engine.wrap(none, out);
        } else if (in.hasRemaining()) {
          // NEED_UNWRAP, or data that arrived after this side finished.
          SSLEngineResult r = engine.unwrap(in, app);
          if (r.getStatus() == SSLEngineResult.Status.BUFFER_UNDERFLOW) {
            return;
          }
        } else {
          return;
        }
      }
    } finally {
      in.compact();
    }
  }
}
