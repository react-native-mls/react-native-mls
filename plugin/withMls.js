// Expo config plugin for react-native-mls.
//
// The library is an ordinary autolinked Turbo Module, so the plugin only
// makes sure the app's native settings meet what the prebuilt Rust binaries
// need. It raises minimums but never lowers a value the app already set.
const {
  createRunOncePlugin,
  withGradleProperties,
  withPodfileProperties,
  WarningAggregator,
} = loadConfigPlugins();

// Resolve config plugins through the app's own `expo` package, as Expo
// recommends: it works with strict package managers (pnpm) where
// @expo/config-plugins is not hoisted. The fallback serves this repo's tests,
// where expo is only installed in the example workspace.
function loadConfigPlugins() {
  try {
    return require('expo/config-plugins');
  } catch {
    return require('@expo/config-plugins');
  }
}

const pkg = require('../package.json');

const MIN_ANDROID_SDK = 24;
const MIN_IOS_VERSION = '15.1';

function compareVersions(a, b) {
  const pa = String(a).split('.').map(Number);
  const pb = String(b).split('.').map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d !== 0) return d;
  }
  return 0;
}

function maxVersion(a, b) {
  if (!a) return b;
  return compareVersions(a, b) >= 0 ? String(a) : String(b);
}

/**
 * @param {import('@expo/config-plugins').ExpoConfig} config
 * @param {{ android?: { minSdkVersion?: number }, ios?: { deploymentTarget?: string } } | void} props
 */
function withMls(config, props) {
  const options = props || {};
  // Minimums to enforce. Our own minimums only apply to values the app set
  // explicitly: when a value is absent, React Native / Expo use their own
  // default, which is already at least ours, and writing ours could lower it.
  const requestedSdk = Number(options.android?.minSdkVersion) || undefined;
  const requestedIos = options.ios?.deploymentTarget;
  const minSdk = Math.max(MIN_ANDROID_SDK, requestedSdk || 0);
  const iosTarget = maxVersion(requestedIos, MIN_IOS_VERSION);

  // Warn on each platform that turns the New Architecture off, either for
  // itself or for the whole app.
  for (const platform of ['android', 'ios']) {
    const setting = config[platform]?.newArchEnabled ?? config.newArchEnabled;
    if (setting === false) {
      WarningAggregator.addWarningForPlatform(
        platform,
        'react-native-mls',
        'react-native-mls is a Turbo Module and requires the New Architecture. Remove `newArchEnabled: false` from your app config.'
      );
    }
  }

  config = withGradleProperties(config, (cfg) => {
    const key = 'android.minSdkVersion';
    const existing = cfg.modResults.find(
      (item) => item.type === 'property' && item.key === key
    );
    if (existing) {
      if (!(Number(existing.value) >= minSdk)) existing.value = String(minSdk);
    } else if (requestedSdk) {
      cfg.modResults.push({ type: 'property', key, value: String(minSdk) });
    }
    return cfg;
  });

  config = withPodfileProperties(config, (cfg) => {
    const key = 'ios.deploymentTarget';
    const existing = cfg.modResults[key];
    if (existing) {
      cfg.modResults[key] = maxVersion(existing, iosTarget);
    } else if (requestedIos) {
      cfg.modResults[key] = iosTarget;
    }
    return cfg;
  });

  return config;
}

module.exports = createRunOncePlugin(withMls, pkg.name, pkg.version);
module.exports.MIN_ANDROID_SDK = MIN_ANDROID_SDK;
module.exports.MIN_IOS_VERSION = MIN_IOS_VERSION;
