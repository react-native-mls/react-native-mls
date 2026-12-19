import { useEffect, useState } from 'react';
import { ScrollView, StyleSheet, Text } from 'react-native';
import { isAvailable, nativeVersion } from '@react-native-mls/react-native-mls';
import { runDemo } from './demo';

export default function App() {
  const [lines, setLines] = useState<string[]>([]);

  useEffect(() => {
    if (!isAvailable()) {
      setLines(['Native module not available: use a development build.']);
      return;
    }
    const log = (line: string) => setLines((prev) => [...prev, line]);
    log(`react-native-mls native ${nativeVersion()}`);
    runDemo(log).catch((e) => log(`Error: ${String(e)}`));
  }, []);

  return (
    <ScrollView contentContainerStyle={styles.container}>
      {lines.map((line, i) => (
        <Text key={i} style={styles.line}>
          {line}
        </Text>
      ))}
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: { padding: 24, paddingTop: 80, gap: 12 },
  line: { fontSize: 16 },
});
