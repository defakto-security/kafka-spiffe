package security.defakto.kafka.spiffe;

import java.security.cert.Certificate;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import io.spiffe.spiffeid.SpiffeId;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import org.apache.kafka.common.Configurable;
import org.apache.kafka.common.security.auth.AuthenticationContext;
import org.apache.kafka.common.security.auth.KafkaPrincipal;
import org.apache.kafka.common.security.auth.KafkaPrincipalBuilder;
import org.apache.kafka.common.security.auth.KafkaPrincipalSerde;
import org.apache.kafka.common.security.auth.SaslAuthenticationContext;
import org.apache.kafka.common.security.auth.SslAuthenticationContext;
import org.apache.kafka.common.security.authenticator.DefaultKafkaPrincipalBuilder;
import org.apache.kafka.common.security.ssl.SslPrincipalMapper;
import org.apache.kafka.common.errors.SerializationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Names a client by the SPIFFE ID in its certificate.
 *
 * <p>A client whose certificate has one {@code spiffe://} URI SAN becomes {@code User:<spiffe id>},
 * so an ACL can name the exact workload. A certificate with no SPIFFE ID gets the name Kafka's
 * default builder would give it (the subject DN). Strimzi depends on that for its own
 * inter-broker and operator certificates.
 *
 * <p>A certificate with more than one SPIFFE ID, or one that is not a valid SPIFFE ID, is refused:
 * {@code build} throws and Kafka closes the connection. The SPIFFE spec allows one URI SAN in an
 * SVID.
 *
 * <p>This builder is set for the whole broker, but only listeners named in
 * {@code spiffe.principal.listeners} read a SPIFFE ID. Those are the listeners that use
 * {@link SpiffeSslEngineFactory}, which checks the certificate against the SPIFFE bundle. On any
 * other listener the certificate comes from another CA, and its SAN proves nothing.
 */
public final class SpiffeKafkaPrincipalBuilder
    implements KafkaPrincipalBuilder, KafkaPrincipalSerde, Configurable {

  private static final Logger log = LoggerFactory.getLogger(SpiffeKafkaPrincipalBuilder.class);
  private static final String SPIFFE_SCHEME = "spiffe";
  private static final int SAN_URI = 6; // GeneralName uniformResourceIdentifier
  static final String LISTENERS_CONFIG = "spiffe.principal.listeners";
  // These live in the broker module, which the plugins do not compile against.
  private static final String MAPPING_RULES_CONFIG = "ssl.principal.mapping.rules";
  private static final String DEFAULT_MAPPING_RULES = "DEFAULT";

  // Kafka's default builder: handles non-SPIFFE certificates, other listeners and (de)serialization.
  private DefaultKafkaPrincipalBuilder fallback = newFallback(DEFAULT_MAPPING_RULES);

  // Upper-case names of the listeners that read a SPIFFE ID. Empty means none.
  private Set<String> spiffeListeners = Set.of();

  public SpiffeKafkaPrincipalBuilder() {}

  @Override
  public void configure(Map<String, ?> configs) {
    Object rules = configs.get(MAPPING_RULES_CONFIG);
    fallback = newFallback(rules == null ? DEFAULT_MAPPING_RULES : rules.toString());

    Set<String> names = new HashSet<>();
    Object listeners = configs.get(LISTENERS_CONFIG);
    if (listeners != null) {
      for (String name : listeners.toString().split("\\s*,\\s*")) {
        if (!name.isEmpty()) {
          names.add(name.toUpperCase(Locale.ROOT));
        }
      }
    }
    spiffeListeners = Set.copyOf(names);
    if (spiffeListeners.isEmpty()) {
      log.warn("{} is not set, so no listener reads a SPIFFE ID and every client is named by its subject", LISTENERS_CONFIG);
    }
  }

  private static DefaultKafkaPrincipalBuilder newFallback(String mappingRules) {
    return new DefaultKafkaPrincipalBuilder(null, SslPrincipalMapper.fromRules(mappingRules));
  }

  /**
   * Kafka's default name for the client. A mapping rule could turn a subject into a string that
   * looks like a SPIFFE ID, so a name that starts with {@code spiffe:} is refused here.
   */
  private KafkaPrincipal named(AuthenticationContext context) {
    if (context instanceof SaslAuthenticationContext
        && "GSSAPI".equals(((SaslAuthenticationContext) context).server().getMechanismName())) {
      // Kafka's default builder needs a Kerberos name mapper this class does not build. Say so, not NPE.
      throw new IllegalArgumentException("GSSAPI (Kerberos) is not supported with this principal builder");
    }
    KafkaPrincipal principal = fallback.build(context);
    if (principal.getName().regionMatches(true, 0, SPIFFE_SCHEME + ":", 0, SPIFFE_SCHEME.length() + 1)) {
      throw new IllegalArgumentException("a client name from the subject must not look like a SPIFFE ID");
    }
    return principal;
  }

  @Override
  public KafkaPrincipal build(AuthenticationContext context) {
    if (!(context instanceof SslAuthenticationContext)) {
      return named(context);
    }
    SslAuthenticationContext ssl = (SslAuthenticationContext) context;
    if (!spiffeListeners.contains(ssl.listenerName().toUpperCase(Locale.ROOT))) {
      return named(context);
    }
    SSLSession session = ssl.session();
    List<String> ids;
    try {
      Certificate[] chain = session.getPeerCertificates();
      if (chain == null || chain.length == 0 || !(chain[0] instanceof X509Certificate)) {
        return named(context);
      }
      ids = spiffeUriSans((X509Certificate) chain[0]);
    } catch (SSLPeerUnverifiedException e) {
      // The handshake requires a client certificate, so this should not happen.
      return named(context);
    } catch (CertificateParsingException e) {
      throw new IllegalArgumentException("cannot read the subject alternative names of the client certificate", e);
    }
    if (ids.isEmpty()) {
      return named(context);
    }
    if (ids.size() > 1 || !isValidSpiffeId(ids.get(0))) {
      // Refuse the connection. User:ANONYMOUS is what plaintext clients get and can match wildcard ACLs.
      throw new IllegalArgumentException(
          "the client certificate has " + ids.size() + " SPIFFE URI SANs, or one that is not a valid SPIFFE ID");
    }
    return new KafkaPrincipal(KafkaPrincipal.USER_TYPE, ids.get(0));
  }

  /** Returns every URI SAN that starts with {@code spiffe:}, ignoring case as URI schemes do. */
  static List<String> spiffeUriSans(X509Certificate cert) throws CertificateParsingException {
    Collection<List<?>> sans = cert.getSubjectAlternativeNames();
    List<String> out = new ArrayList<>();
    if (sans == null) {
      return out;
    }
    for (List<?> san : sans) {
      if (san.size() >= 2
          && san.get(0) instanceof Integer
          && (Integer) san.get(0) == SAN_URI
          && san.get(1) instanceof String
          && ((String) san.get(1)).regionMatches(true, 0, SPIFFE_SCHEME + ":", 0, SPIFFE_SCHEME.length() + 1)) {
        out.add((String) san.get(1));
      }
    }
    return out;
  }

  /**
   * True when the SPIFFE library accepts the ID and its canonical form is the ID as written. The
   * principal name is the string unchanged, so an ACL can only match the exact form.
   */
  static boolean isValidSpiffeId(String id) {
    try {
      SpiffeId parsed = SpiffeId.parse(id);
      // A bare trust domain is a valid SPIFFE ID but names no workload.
      return !parsed.getPath().isEmpty() && parsed.toString().equals(id);
    } catch (RuntimeException e) {
      return false;
    }
  }

  @Override
  public byte[] serialize(KafkaPrincipal principal) throws SerializationException {
    return fallback.serialize(principal);
  }

  @Override
  public KafkaPrincipal deserialize(byte[] bytes) throws SerializationException {
    return fallback.deserialize(bytes);
  }
}
