"""
gui_quick_look.py: Preview changelogs from a list with Quick Look

Uses the same preview panel as Finder: the space bar opens and closes it, it zooms out of
the selected row and back into it, and the arrow keys switch to another row while it's open.
"""

import wx
import objc
import logging
import tempfile

from pathlib import Path

from AppKit import NSEventTypeKeyDown, NSResponder
from Foundation import NSURL, NSIntersectionRect, NSIsEmptyRect, NSZeroRect
from Quartz.QuickLookUI import QLPreviewPanel

from .. import constants

from ..support import updates

from . import gui_support


# Virtual key codes of the arrow keys, and how far they move the selection
ARROW_KEYS: dict = {
    125:  1,  # Down
    126: -1,  # Up
}


class BridgePatcherQuickLookController(NSResponder):
    """
    Tells the Quick Look panel what to show, and where it zooms out of

    The panel looks for its controller in the responder chain of the active window, so
    this is added to the chain of the window with the list.
    """

    # macOS can call the methods below before setup() ran or after close()
    preview = None

    @objc.python_method
    def setup(self, preview: "ChangelogPreview") -> None:
        self.preview = preview

    def acceptsPreviewPanelControl_(self, panel) -> bool:
        return self.preview is not None

    def beginPreviewPanelControl_(self, panel) -> None:
        panel.setDelegate_(self)
        panel.setDataSource_(self)

    def endPreviewPanelControl_(self, panel) -> None:
        panel.setDelegate_(None)
        panel.setDataSource_(None)

    def numberOfPreviewItemsInPreviewPanel_(self, panel) -> int:
        return 1 if self.preview is not None and self.preview.selected_file() else 0

    def previewPanel_previewItemAtIndex_(self, panel, index):
        file = self.preview.selected_file() if self.preview is not None else None
        return NSURL.fileURLWithPath_(str(file)) if file else None

    def previewPanel_handleEvent_(self, panel, event) -> bool:
        if self.preview is None or event.type() != NSEventTypeKeyDown or event.keyCode() not in ARROW_KEYS:
            return False
        self.preview.move_selection(ARROW_KEYS[event.keyCode()])
        return True

    def previewPanel_sourceFrameOnScreenForPreviewItem_(self, panel, item):
        # An empty frame makes the panel fade instead of zoom
        return self.preview.selected_row_frame() if self.preview is not None else NSZeroRect


class ChangelogPreview:
    """
    Add Quick Look to a dialog that lists releases

    Call close() before the dialog is destroyed.

    Parameters:
        dialog:   Dialog with one wx.ListBox
        releases: updates.older_versions_offered(), in the order of the list
    """
    def __init__(self, dialog: wx.Dialog, releases: list) -> None:
        self.releases: list = releases
        self.list_box: wx.ListBox = next(child for child in dialog.GetChildren() if isinstance(child, wx.ListBox))
        self.temp_dir = tempfile.TemporaryDirectory(prefix="bridgepatcher-changelog-")

        # The list's NSTableView is inside of an NSScrollView
        view = objc.objc_object(c_void_p=int(self.list_box.GetHandle()))
        self.table = view.documentView() if view.respondsToSelector_("documentView") else view
        self.window = self.table.window()

        self.controller = BridgePatcherQuickLookController.alloc().init()
        self.controller.setup(self)
        self.next_responder = self.window.nextResponder()
        self.controller.setNextResponder_(self.next_responder)
        self.window.setNextResponder_(self.controller)

        dialog.Bind(wx.EVT_CHAR_HOOK, self._on_key)
        self.list_box.Bind(wx.EVT_LISTBOX, self._on_select)


    def selected_file(self) -> Path | None:
        """
        Changelog of the selected release as a file, which Quick Look needs
        """
        selection = self.list_box.GetSelection()
        if selection == wx.NOT_FOUND:
            return None
        release = self.releases[selection]
        file = Path(self.temp_dir.name) / f"{constants.APP_NAME} {release['Version']} Changelog.html"
        if not file.exists():
            changelog = updates.changelog_from_release_notes(release["Changelog"], release["SHA256"], release["Link"])
            file.write_text(gui_support.changelog_html(changelog), encoding="utf-8")
        return file


    def selected_row_frame(self):
        """
        Where the selected row is on the screen, empty if it's scrolled out of view
        """
        row = self.table.selectedRow()
        if row < 0 or not self.window.isVisible():
            return NSZeroRect
        frame = NSIntersectionRect(self.table.rectOfRow_(row), self.table.visibleRect())
        if NSIsEmptyRect(frame):
            return NSZeroRect
        return self.window.convertRectToScreen_(self.table.convertRect_toView_(frame, None))


    def move_selection(self, step: int) -> None:
        """
        Select the next or previous release while the panel has the keyboard focus
        """
        selection = self.list_box.GetSelection() + step
        if not 0 <= selection < self.list_box.GetCount():
            return
        self.list_box.SetSelection(selection)
        self.list_box.EnsureVisible(selection)
        self._reload()


    def toggle(self) -> None:
        """
        Open the panel, or close it if it's open
        """
        if self._is_open():
            QLPreviewPanel.sharedPreviewPanel().orderOut_(None)
            return
        if not self.selected_file():
            return

        panel = QLPreviewPanel.sharedPreviewPanel()
        # The dialog is modal and stays on top: without these, the panel wouldn't
        # react to anything and would open behind it
        panel.setWorksWhenModal_(True)
        panel.setLevel_(max(panel.level(), self.window.level() + 1))
        panel.updateController()
        if panel.currentController() != self.controller:
            logging.warning("Quick Look didn't find its controller, setting it directly")
            self.controller.beginPreviewPanelControl_(panel)
        panel.reloadData()
        panel.makeKeyAndOrderFront_(None)


    def close(self) -> None:
        """
        Close the panel, take the controller out of the responder chain and delete the files
        """
        if QLPreviewPanel.sharedPreviewPanelExists():
            panel = QLPreviewPanel.sharedPreviewPanel()
            if panel.isVisible():
                panel.orderOut_(None)
            # The panel doesn't retain them
            if panel.dataSource() == self.controller:
                self.controller.endPreviewPanelControl_(panel)
        self.window.setNextResponder_(self.next_responder)
        self.controller.setup(None)
        self.temp_dir.cleanup()


    def _is_open(self) -> bool:
        # sharedPreviewPanel() would create the panel
        return bool(QLPreviewPanel.sharedPreviewPanelExists() and QLPreviewPanel.sharedPreviewPanel().isVisible())


    def _reload(self) -> None:
        if self._is_open():
            QLPreviewPanel.sharedPreviewPanel().reloadData()


    def _on_select(self, event: wx.CommandEvent) -> None:
        self._reload()
        event.Skip()


    def _on_key(self, event: wx.KeyEvent) -> None:
        # The space bar still presses a button that has the keyboard focus
        if event.GetKeyCode() != wx.WXK_SPACE or event.HasAnyModifiers() or wx.Window.FindFocus() != self.list_box:
            event.Skip()
            return
        # Holding it down must not open and close the panel over and over
        if not event.IsAutoRepeat():
            self.toggle()
