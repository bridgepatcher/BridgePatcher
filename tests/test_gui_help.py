import importlib.util
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
CONSTANTS_FILE = REPO_ROOT / "bridgepatcher" / "constants.py"
GUI_HELP_FILE = REPO_ROOT / "bridgepatcher" / "wx_gui" / "gui_help.py"


class _FakeWidget:
    def __init__(self, parent, label="", pos=(-1, 0), size=(100, 20)):
        self.parent = parent
        self.label = label
        self._pos = pos
        self._size = size
        self.bindings = {}

    def SetFont(self, _font):
        return None

    def Centre(self, _direction=None):
        return None

    def GetPosition(self):
        return self._pos

    def GetSize(self):
        return self._size

    def Bind(self, event, handler):
        self.bindings[event] = handler


class _FakeFrame:
    def __init__(self, size=(300, 320)):
        self._size = size
        self.closed = False

    def GetTextExtent(self, text):
        return (len(text) * 8, 16)

    def GetSize(self):
        return self._size

    def SetSize(self, size):
        self._size = size

    def Close(self):
        self.closed = True


def _load_modules():
    pkg = "_gui_help_test_pkg"
    for key in list(sys.modules):
        if key == pkg or key.startswith(f"{pkg}."):
            del sys.modules[key]

    def _pkg_mod(name: str, rel: str) -> types.ModuleType:
        mod = types.ModuleType(name)
        mod.__path__ = [str(REPO_ROOT / rel)]
        sys.modules[name] = mod
        return mod

    _pkg_mod(pkg, "bridgepatcher")
    datasets_mod = _pkg_mod(f"{pkg}.datasets", "bridgepatcher/datasets")
    detections_mod = _pkg_mod(f"{pkg}.detections", "bridgepatcher/detections")
    support_mod = _pkg_mod(f"{pkg}.support", "bridgepatcher/support")
    wx_gui_mod = _pkg_mod(f"{pkg}.wx_gui", "bridgepatcher/wx_gui")

    os_data_mod = types.ModuleType(f"{pkg}.datasets.os_data")
    os_data_mod.os_data = types.SimpleNamespace(
        mojave=18,
        big_sur=20,
        monterey=21,
        ventura=22,
        sonoma=23,
        sequoia=24,
        tahoe=25,
    )
    sys.modules[f"{pkg}.datasets.os_data"] = os_data_mod
    datasets_mod.os_data = os_data_mod

    device_probe_mod = types.ModuleType(f"{pkg}.detections.device_probe")
    device_probe_mod.Computer = object
    sys.modules[f"{pkg}.detections.device_probe"] = device_probe_mod
    detections_mod.device_probe = device_probe_mod

    gatekeeper_mod = types.ModuleType(f"{pkg}.support.gatekeeper")
    sys.modules[f"{pkg}.support.gatekeeper"] = gatekeeper_mod
    support_mod.gatekeeper = gatekeeper_mod

    injected_packaging = importlib.util.find_spec("packaging") is None
    if injected_packaging:
        fake_packaging = types.ModuleType("packaging")
        fake_version = types.ModuleType("packaging.version")
        fake_version.InvalidVersion = ValueError
        fake_version.parse = lambda value: value
        fake_packaging.version = fake_version
        sys.modules["packaging"] = fake_packaging
        sys.modules["packaging.version"] = fake_version

    try:
        constants_spec = importlib.util.spec_from_file_location(f"{pkg}.constants", CONSTANTS_FILE)
        constants_mod = importlib.util.module_from_spec(constants_spec)
        sys.modules[f"{pkg}.constants"] = constants_mod
        constants_spec.loader.exec_module(constants_mod)
    finally:
        if injected_packaging:
            sys.modules.pop("packaging.version", None)
            sys.modules.pop("packaging", None)

    gui_support_mod = types.ModuleType(f"{pkg}.wx_gui.gui_support")
    gui_support_mod.font_factory = lambda size, weight: (size, weight)
    sys.modules[f"{pkg}.wx_gui.gui_support"] = gui_support_mod
    wx_gui_mod.gui_support = gui_support_mod

    buttons = []

    class _RecordingButton(_FakeWidget):
        def __init__(self, parent, label="", pos=(-1, 0), size=(100, 30)):
            super().__init__(parent, label=label, pos=pos, size=size)
            buttons.append(self)

    fake_wx = types.ModuleType("wx")
    fake_wx.Frame = _FakeFrame
    fake_wx.Dialog = _FakeFrame
    fake_wx.Event = object
    fake_wx.StaticText = _FakeWidget
    gui_support_mod.Button = _RecordingButton
    gui_support_mod.Frame = _FakeFrame
    fake_wx.FONTWEIGHT_BOLD = 1
    fake_wx.FONTWEIGHT_NORMAL = 0
    fake_wx.HORIZONTAL = 4
    fake_wx.EVT_BUTTON = "EVT_BUTTON"

    previous_wx = sys.modules.get("wx")
    sys.modules["wx"] = fake_wx
    try:
        gui_spec = importlib.util.spec_from_file_location(f"{pkg}.wx_gui.gui_help", GUI_HELP_FILE)
        gui_mod = importlib.util.module_from_spec(gui_spec)
        sys.modules[f"{pkg}.wx_gui.gui_help"] = gui_mod
        gui_spec.loader.exec_module(gui_mod)
    finally:
        if previous_wx is None:
            sys.modules.pop("wx", None)
        else:
            sys.modules["wx"] = previous_wx

    return constants_mod, gui_mod, buttons, fake_wx


class TestHelpFrameRedditLink(unittest.TestCase):
    def setUp(self):
        self.constants_mod, self.gui_mod, self.buttons, self.fake_wx = _load_modules()
        self.constants = self.constants_mod.Constants()

    def test_reddit_constant_and_allowed_hosts(self):
        self.assertEqual(self.constants.reddit_link, "https://www.reddit.com/r/BridgePatcher/")
        self.assertIn("www.reddit.com", self.gui_mod.HelpFrame.ALLOWED_HOSTS)

    def test_open_link_allows_reddit_and_blocks_untrusted_urls(self):
        frame = object.__new__(self.gui_mod.HelpFrame)

        with mock.patch.object(self.gui_mod.webbrowser, "open") as open_mock:
            frame._open_link(self.constants.reddit_link)
            open_mock.assert_called_once_with("https://www.reddit.com/r/BridgePatcher/")

        for bad_url in (
            "http://www.reddit.com/r/BridgePatcher/",
            "https://reddit.com.evil.example/r/BridgePatcher/",
            "https://evil.example/r/BridgePatcher/",
            "javascript:alert(1)",
        ):
            with mock.patch.object(self.gui_mod.webbrowser, "open") as open_mock:
                frame._open_link(bad_url)
                open_mock.assert_not_called()

    def test_generate_elements_adds_reddit_button_and_scales_dialog(self):
        helper = object.__new__(self.gui_mod.HelpFrame)
        helper.constants = self.constants
        dialog = _FakeFrame(size=(300, 320))

        self.gui_mod.wx = self.fake_wx
        helper._generate_elements(dialog)

        labels = [btn.label for btn in self.buttons]
        self.assertIn("Join r/BridgePatcher on Reddit", labels)

        reddit_btn = next(btn for btn in self.buttons if btn.label == "Join r/BridgePatcher on Reddit")
        return_btn = next(btn for btn in self.buttons if btn.label == "Return to Main Menu")
        self.assertGreater(dialog.GetSize()[1], return_btn.GetPosition()[1] + return_btn.GetSize()[1])

        with mock.patch.object(self.gui_mod.webbrowser, "open") as open_mock:
            reddit_btn.bindings[self.fake_wx.EVT_BUTTON](None)
            open_mock.assert_called_once_with("https://www.reddit.com/r/BridgePatcher/")


if __name__ == "__main__":
    unittest.main()
