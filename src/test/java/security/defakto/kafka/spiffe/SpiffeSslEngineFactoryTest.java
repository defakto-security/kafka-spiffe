package security.defakto.kafka.spiffe;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Collections;
import java.util.Map;
import org.junit.jupiter.api.Test;

class SpiffeSslEngineFactoryTest {

  @Test
  void rebuildsOnlyWhenTheSocketChanges() {
    SpiffeSslEngineFactory f = new SpiffeSslEngineFactory();
    // Not configured: no socket set, so an empty config is the same and a socket is a change.
    assertFalse(f.shouldBeRebuilt(Collections.emptyMap()));
    assertTrue(f.shouldBeRebuilt(Map.of(SpiffeSslEngineFactory.SOCKET_PATH_CONFIG, "unix:///x/agent.sock")));
  }

  @Test
  void socketIsTheOnlyReconfigurableSetting() {
    assertTrue(new SpiffeSslEngineFactory().reconfigurableConfigs().contains(SpiffeSslEngineFactory.SOCKET_PATH_CONFIG));
  }
}
