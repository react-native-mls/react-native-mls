const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  compileModsAsync,
} = require('@expo/config-plugins/build/plugins/mod-compiler');
const withMls = require('../app.plugin');

async function run(config, props, { gradle = '', podfile = {} } = {}) {
  // A throwaway native project with just the two files the plugin edits.
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'rn-mls-plugin-'));
  fs.mkdirSync(path.join(root, 'android'));
  fs.mkdirSync(path.join(root, 'ios'));
  fs.writeFileSync(path.join(root, 'android/gradle.properties'), gradle);
  fs.writeFileSync(
    path.join(root, 'ios/Podfile.properties.json'),
    JSON.stringify(podfile)
  );
  await compileModsAsync(
    withMls({ name: 'test', slug: 'test', ...config }, props),
    {
      projectRoot: root,
      platforms: ['android', 'ios'],
      assertMissingModProviders: false,
    }
  );
  const out = {
    gradle: fs.readFileSync(
      path.join(root, 'android/gradle.properties'),
      'utf8'
    ),
    podfile: JSON.parse(
      fs.readFileSync(path.join(root, 'ios/Podfile.properties.json'), 'utf8')
    ),
  };
  fs.rmSync(root, { recursive: true, force: true });
  return out;
}

const prop = (gradle) => /^android\.minSdkVersion=(.*)$/m.exec(gradle)?.[1];

describe('react-native-mls config plugin', () => {
  it('leaves unset values to the platform defaults', async () => {
    const { gradle, podfile } = await run({});
    expect(prop(gradle)).toBeUndefined();
    expect(podfile['ios.deploymentTarget']).toBeUndefined();
  });

  it('never lowers higher values set by the app', async () => {
    const { gradle, podfile } = await run({}, undefined, {
      gradle: 'android.minSdkVersion=26\n',
      podfile: { 'ios.deploymentTarget': '16.0' },
    });
    expect(prop(gradle)).toBe('26');
    expect(podfile['ios.deploymentTarget']).toBe('16.0');
  });

  it('raises values below the minimum', async () => {
    const { gradle, podfile } = await run({}, undefined, {
      gradle: 'android.minSdkVersion=21\n',
      podfile: { 'ios.deploymentTarget': '13.4' },
    });
    expect(prop(gradle)).toBe('24');
    expect(podfile['ios.deploymentTarget']).toBe('15.1');
  });

  it('accepts higher minimums as options', async () => {
    const { gradle, podfile } = await run(
      {},
      { android: { minSdkVersion: 28 }, ios: { deploymentTarget: '17.0' } }
    );
    expect(prop(gradle)).toBe('28');
    expect(podfile['ios.deploymentTarget']).toBe('17.0');
  });

  it('is matched by the podspec', () => {
    // `ubrn generate` rewrites MlsNative.podspec; this fails if a
    // regeneration links another framework.
    const podspec = fs.readFileSync(
      path.join(__dirname, '..', 'MlsNative.podspec'),
      'utf8'
    );
    expect(podspec).toContain(
      's.vendored_frameworks = "build/ReactNativeMlsFramework.xcframework"'
    );
  });
});
