package security.defakto.kafka.spiffe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class SpiffeSslEngineFactoryTest {

  private static final String KEY = SpiffeSslEngineFactory.SOCKET_PATH_CONFIG;

  @Test
  void nothingIsRebuiltOrReconfigured() {
    // Kafka never passes this class's own keys to a running factory, so claiming them would mislead.
    SpiffeSslEngineFactory f = new SpiffeSslEngineFactory();
    assertFalse(f.shouldBeRebuilt(Map.of(KEY, "unix:///x/agent.sock")));
    assertTrue(f.reconfigurableConfigs().isEmpty());
  }

  @Test
  void plainKeyWins() {
    assertEquals("a", SpiffeSslEngineFactory.setting(Map.of(KEY, "a", "listener.name.x." + KEY, "b"), KEY));
  }

  @Test
  void listenerPrefixedKeyIsFound() {
    // Kafka hands over a key it does not know under its listener prefix.
    assertEquals("a", SpiffeSslEngineFactory.setting(Map.of("listener.name.spiffe-9093." + KEY, "a"), KEY));
    assertNull(SpiffeSslEngineFactory.setting(Map.of(), KEY));
  }

  @Test
  void sameValueOnTwoListenersIsFine() {
    Map<String, String> m = Map.of("listener.name.a-1." + KEY, "s", "listener.name.b-2." + KEY, "s");
    assertEquals("s", SpiffeSslEngineFactory.setting(m, KEY));
  }

  @Test
  void differentValuesOnTwoListenersAreRefused() {
    Map<String, String> m = Map.of("listener.name.a-1." + KEY, "s1", "listener.name.b-2." + KEY, "s2");
    assertThrows(IllegalArgumentException.class, () -> SpiffeSslEngineFactory.setting(m, KEY));
  }

}
