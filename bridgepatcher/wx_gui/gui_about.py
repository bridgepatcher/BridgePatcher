"""
gui_about.py: About frame
"""

import wx
import wx.html2
import markdown
import re
import logging
from pathlib import Path
from urllib.parse import urlsplit
from .. import constants
from ..support import image_handler, network_handler


# GitHub alert types ("> [!CAUTION]") and the label GitHub shows for each.
GITHUB_ALERTS = {
    "NOTE":      "Note",
    "TIP":       "Tip",
    "IMPORTANT": "Important",
    "WARNING":   "Warning",
    "CAUTION":   "Caution",
}



class AboutFrame(wx.Frame):

    def __init__(self, global_constants: constants.Constants) -> None:
        if wx.FindWindowByName("About"):
            return

        logging.info("Generating About frame")
        super(AboutFrame, self).__init__(None, title="About", size=(500, 600), style=wx.DEFAULT_FRAME_STYLE & ~(wx.RESIZE_BORDER | wx.MAXIMIZE_BOX))
        self.constants: constants.Constants = global_constants
        self.Centre()
        self.hyperlink_colour = (25, 179, 231)

        self._generate_elements(self)

        self.Show()


    def _generate_elements(self, frame: wx.Frame) -> None:

        self.webview = wx.html2.WebView.New(self)
        network_handler.set_web_view_user_agent(self.webview, "About window's")
        # Without these, a clicked link loaded inside the About window (e.g. a
        # GitHub sign-up page), and links that page opens in a new tab
        # (target="_blank", like "Terms of Service") did nothing, as wx drops
        # new window requests that have no handler
        self.webview.Bind(wx.html2.EVT_WEBVIEW_NAVIGATING, self._on_navigating)
        self.webview.Bind(wx.html2.EVT_WEBVIEW_NEWWINDOW, self._on_new_window)

        sizer = wx.BoxSizer(wx.VERTICAL)
        sizer.Add(self.webview, 1, wx.EXPAND)
        self.SetSizer(sizer)

        self.load_markdown()

    def load_markdown(self):
        markdown_text = Path("./README.md").read_text(encoding="utf-8")

        # Call your custom function here.
        html_body = self.render_markdown(markdown_text)

        html_document = f"""<!doctype html>
<html>
<head>
    <meta charset="utf-8">

    <style>
        :root {{
            color-scheme: light;

            --background: #ffffff;
            --foreground: #202124;
            --muted-foreground: #5f6368;
            --link: #268bd2;
            --code-background: #f0f0f0;
            --border: #999999;
            --blockquote-border: #cccccc;
        }}

        html,
        body {{
            background: var(--background);
            color: var(--foreground);
        }}

        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI",
                         sans-serif;
            max-width: 900px;
            margin: 0 auto;
            padding: 24px;
            line-height: 1.5;
        }}

        img {{
            max-width: 100%;
            height: auto;
        }}

        input[type="checkbox"] {{
            width: 1.1em;
            height: 1.1em;
            vertical-align: middle;
            margin-right: 0.4em;
        }}

        .task-list-item {{
            list-style: none;
        }}

        ul:has(.task-list-item) {{
            padding-left: 0;
        }}

        pre {{
            overflow-x: auto;
            padding: 12px;
            border-radius: 6px;
            background: var(--code-background);
            color: var(--foreground);
        }}

        code {{
            background: var(--code-background);
            color: var(--foreground);
        }}

        table {{
            border-collapse: collapse;
        }}

        th,
        td {{
            border: 1px solid var(--border);
            padding: 6px 10px;
        }}

        blockquote {{
            margin-left: 0;
            padding-left: 16px;
            border-left: 4px solid var(--blockquote-border);
            color: var(--muted-foreground);
        }}

        a {{
            color: var(--link);
        }}

        .markdown-alert {{
            margin: 16px 0;
            padding: 8px 16px;
            border-left: 4px solid var(--alert-color);
        }}

        .markdown-alert > :last-child {{
            margin-bottom: 0;
        }}

        .markdown-alert-title {{
            margin-top: 0;
            font-weight: 600;
            color: var(--alert-color);
        }}

        .markdown-alert-note      {{ --alert-color: #0969da; }}
        .markdown-alert-tip       {{ --alert-color: #1a7f37; }}
        .markdown-alert-important {{ --alert-color: #8250df; }}
        .markdown-alert-warning   {{ --alert-color: #9a6700; }}
        .markdown-alert-caution   {{ --alert-color: #cf222e; }}

        @media (prefers-color-scheme: dark) {{
            :root {{
                color-scheme: dark;

                --background: #0d1117;
                --foreground: #e6edf3;
                --muted-foreground: #8b949e;
                --link: #58a6ff;
                --code-background: #161b22;
                --border: #30363d;
                --blockquote-border: #30363d;
            }}

            .markdown-alert-note      {{ --alert-color: #4493f8; }}
            .markdown-alert-tip       {{ --alert-color: #3fb950; }}
            .markdown-alert-important {{ --alert-color: #ab7df8; }}
            .markdown-alert-warning   {{ --alert-color: #d29922; }}
            .markdown-alert-caution   {{ --alert-color: #f85149; }}
        }}
    </style>
</head>
<body>
{html_body}
</body>
</html>
"""

        # This lets relative images and links resolve relative to the
        # directory containing the Markdown file.
        base_url = Path(self.constants.app_icon_path_png).resolve().parent.as_uri() + "/"

        self.webview.SetPage(html_document, base_url)


    def _on_navigating(self, event: wx.html2.WebViewEvent) -> None:
        """
        Keep the README in the window, open web links in the default browser

        Local navigation (the README itself, #anchors) stays in the window.
        """
        if urlsplit(event.GetURL()).scheme not in ("http", "https"):
            return
        event.Veto()
        network_handler.open_web_link(event.GetURL(), "About window")


    def _on_new_window(self, event: wx.html2.WebViewEvent) -> None:
        """
        Open links meant for a new window (target="_blank") in the default browser
        """
        network_handler.open_web_link(event.GetURL(), "About window")


    @staticmethod
    def _inline_local_images(text: str) -> str:
        """
        Replace relative image paths (src= / srcset=) with data: URIs.

        The README points at payloads/Resources/AppIcons/*.png. In the built
        app those PNGs are not files on disk but live in BridgePatcher.assets,
        so the WebView could only show the alt text. image_handler resolves
        both the source checkout and the bundled assets.
        """
        def replace(match):
            attribute, quote, value = match.group(1), match.group(2), match.group(3)
            if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", value) or value.startswith("//"):
                return match.group(0)  # http(s):, data:, file: ... stay as they are
            name = Path(value).name
            if not image_handler.exists(name):
                logging.warning(f"About: image not found, leaving as-is: {value}")
                return match.group(0)
            return f"{attribute}={quote}{image_handler.get_data_uri(name)}{quote}"

        return re.sub(r"\b(src|srcset)=([\"'])([^\"'\s]+)\2", replace, text)


    @staticmethod
    def _convert_github_alerts(text: str) -> str:
        """
        Turn GitHub alerts into styled blocks Python-Markdown understands:

            > [!CAUTION]                 <div class="markdown-alert markdown-alert-caution" markdown="1">
            > **Text**           ->      <p class="markdown-alert-title">Caution</p>
                                         **Text**
                                         </div>

        Python-Markdown has no alert support, so without this the "[!CAUTION]"
        marker was shown as plain text inside an ordinary blockquote.
        """
        lines = text.split("\n")
        output = []
        in_fence = False
        i = 0
        while i < len(lines):
            line = lines[i]
            if re.match(r"^\s*(```|~~~)", line):
                in_fence = not in_fence

            match = None if in_fence else re.match(r"^\s*>\s*\[!([A-Za-z]+)\]\s*$", line)
            kind = match.group(1).upper() if match else None
            if kind not in GITHUB_ALERTS:
                output.append(line)
                i += 1
                continue

            body = []
            i += 1
            while i < len(lines) and re.match(r"^\s*>", lines[i]):
                body.append(re.sub(r"^\s*> ?", "", lines[i]))
                i += 1

            output += [
                "",
                f'<div class="markdown-alert markdown-alert-{kind.lower()}" markdown="1">',
                f'<p class="markdown-alert-title">{GITHUB_ALERTS[kind]}</p>',
                "",
                *body,
                "",
                "</div>",
                "",
            ]

        return "\n".join(output)


    def render_markdown(self, text: str):
        text = self._inline_local_images(text)
        text = self._convert_github_alerts(text)

        # Convert bare GitHub-style task lines into Markdown list items.
        #
        # Input:
        #   [X] Installer boots
        #
        # Becomes:
        #   - [X] Installer boots
        text = re.sub(
            r"^(\s*)(\[[ xX]\])\s+(.*)$",
            r"\1- \2 \3",
            text,
            flags=re.MULTILINE,
        )

        html = markdown.markdown(
            text,
            extensions=[
                "extra",
                "tables",
                "fenced_code",
                "sane_lists",
            ],
        )

        # Convert [X] and [ ] inside <li> elements into HTML checkboxes.
        def checkbox_replacement(match):
            checked = match.group(1).lower() == "x"

            return (
                '<li class="task-list-item">'
                '<input type="checkbox" '
                f'{"checked " if checked else ""}'
                'disabled> '
            )

        html = re.sub(
            r"<li>\[([ xX])\]\s*",
            checkbox_replacement,
            html,
            flags=re.IGNORECASE,
        )

        return html