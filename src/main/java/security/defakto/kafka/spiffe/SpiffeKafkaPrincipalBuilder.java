package security.defakto.kafka.spiffe;

import java.net.URI;
import java.net.URISyntaxException;
import java.security.cert.Certificate;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import org.apache.kafka.common.Configurable;
import org.apache.kafka.common.security.auth.AuthenticationContext;
import org.apache.kafka.common.security.auth.KafkaPrincipal;
import org.apache.kafka.common.security.auth.KafkaPrincipalBuilder;
import org.apache.kafka.common.security.auth.KafkaPrincipalSerde;
import org.apache.kafka.common.security.auth.SslAuthenticationContext;
import org.apache.kafka.common.security.authenticator.DefaultKafkaPrincipalBuilder;
import org.apache.kafka.common.security.ssl.SslPrincipalMapper;
import org.apache.kafka.common.errors.SerializationException;

/**
 * Names a client by the SPIFFE ID in its certificate.
 *
 * <p>A client whose certificate has one {@code spiffe://} URI SAN becomes {@code User:<spiffe id>},
 * so an ACL can name the exact workload. A certificate with no SPIFFE ID gets the name Kafka's
 * default builder would give it (the subject DN). Strimzi depends on that for its own
 * inter-broker and operator certificates.
 *
 * <p>A certificate with more than one SPIFFE ID, or one that is not a valid SPIFFE ID, becomes
 * {@code User:ANONYMOUS}. No ACL names it, so it is denied. The SPIFFE spec allows one URI SAN
 * in an SVID.
 */
public final class SpiffeKafkaPrincipalBuilder
    implements KafkaPrincipalBuilder, KafkaPrincipalSerde, Configurable {

  private static final String SPIFFE_SCHEME = "spiffe";
  private static final int SAN_URI = 6; // GeneralName uniformResourceIdentifier
  // These live in the broker module, which the plugins do not compile against.
  private static final String MAPPING_RULES_CONFIG = "ssl.principal.mapping.rules";
  private static final String DEFAULT_MAPPING_RULES = "DEFAULT";

  // Kafka's default builder: handles non-SPIFFE certificates, other listeners and (de)serialization.
  private DefaultKafkaPrincipalBuilder fallback = newFallback(DEFAULT_MAPPING_RULES);

  public SpiffeKafkaPrincipalBuilder() {}

  @Override
  public void configure(Map<String, ?> configs) {
    Object rules = configs.get(MAPPING_RULES_CONFIG);
    fallback = newFallback(rules == null ? DEFAULT_MAPPING_RULES : rules.toString());
  }

  private static DefaultKafkaPrincipalBuilder newFallback(String mappingRules) {
    return new DefaultKafkaPrincipalBuilder(null, SslPrincipalMapper.fromRules(mappingRules));
  }

  @Override
  public KafkaPrincipal build(AuthenticationContext context) {
    if (!(context instanceof SslAuthenticationContext)) {
      return fallback.build(context);
    }
    SSLSession session = ((SslAuthenticationContext) context).session();
    List<String> ids;
    try {
      Certificate[] chain = session.getPeerCertificates();
      if (chain == null || chain.length == 0 || !(chain[0] instanceof X509Certificate)) {
        return fallback.build(context);
      }
      ids = spiffeUriSans((X509Certificate) chain[0]);
    } catch (SSLPeerUnverifiedException e) {
      // The handshake requires a client certificate, so this should not happen.
      return fallback.build(context);
    } catch (CertificateParsingException e) {
      return KafkaPrincipal.ANONYMOUS;
    }
    if (ids.isEmpty()) {
      return fallback.build(context);
    }
    if (ids.size() > 1 || !isValidSpiffeId(ids.get(0))) {
      return KafkaPrincipal.ANONYMOUS;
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
   * A SPIFFE ID is {@code spiffe://<trust domain>/<path>} with no port, user info, query or
   * fragment. The principal name is the ID unchanged, so only the exact lower-case form is accepted.
   */
  static boolean isValidSpiffeId(String id) {
    URI uri;
    try {
      uri = new URI(id);
    } catch (URISyntaxException e) {
      return false;
    }
    // Trust domains may hold underscores, which java.net.URI does not accept as a host, so
    // check the authority itself.
    String authority = uri.getRawAuthority();
    return SPIFFE_SCHEME.equals(uri.getScheme())
        && id.startsWith(SPIFFE_SCHEME + "://")
        && authority != null
        && !authority.isEmpty()
        && authority.indexOf('@') < 0
        && authority.indexOf(':') < 0
        && uri.getQuery() == null
        && uri.getFragment() == null
        && uri.getRawPath() != null
        && uri.getRawPath().length() > 1; // "/" alone is not a workload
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
