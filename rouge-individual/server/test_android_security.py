import unittest
from pathlib import Path
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[2] / 'V2rayNG' / 'app' / 'src' / 'main'
ANDROID = '{http://schemas.android.com/apk/res/android}'
CODE = ROOT / 'java' / 'com' / 'v2ray' / 'ang'

class AndroidSecurity(unittest.TestCase):
    def test_external_attack_surfaces_private(self):
        manifest = ElementTree.parse(ROOT / 'AndroidManifest.xml')
        app = manifest.find('application')
        entries = {node.get(ANDROID+'name'): node for node in app}
        for name in ('.receiver.WidgetProvider', '.receiver.BootReceiver',
                     '.receiver.TaskerReceiver', '.ui.shortcut.TaskerActivity',
                     '.ui.UrlSchemeActivity', '.service.CoreVpnService',
                     '.service.CoreProxyOnlyService', '.service.CoreRootService'):
            self.assertEqual(entries[name].get(ANDROID+'exported'), 'false', name)
        self.assertEqual(entries['.service.QSTileService'].get(ANDROID+'permission'),
                         'android.permission.BIND_QUICK_SETTINGS_TILE')
        self.assertEqual(entries['.ui.main.MainActivity'].get(ANDROID+'exported'), 'true')

    def test_internal_commands_and_status_are_private(self):
        flags = (CODE / 'util' / 'Utils.kt').read_text()
        self.assertIn('fun receiverFlags(): Int = ContextCompat.RECEIVER_NOT_EXPORTED', flags)
        for file in ('core/CoreServiceManager.kt','service/QSTileService.kt','ui/main/MainRepository.kt'):
            self.assertIn('Utils.receiverFlags()', (CODE / file).read_text())
        self.assertIn('`package` = AppConfig.ANG_PACKAGE',
                      (CODE / 'helper' / 'MessageHelper.kt').read_text())

    def test_no_full_profile_logging(self):
        core = (CODE / 'core' / 'CoreServiceManager.kt').read_text()
        self.assertNotIn('LogUtil.d(AppConfig.TAG, result.content)', core)
        url = (CODE / 'ui' / 'UrlSchemeActivity.kt').read_text()
        self.assertNotIn('LogUtil.i(AppConfig.TAG, uriString)', url)
        self.assertNotIn('LogUtil.i(AppConfig.TAG, decodedUrl)', url)
