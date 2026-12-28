from pathlib import Path
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]


def test_public_chat_exposes_one_consistent_indexing_and_social_metadata_set():
    html = (ROOT / "web" / "iaogpt-gpt.html").read_text(encoding="utf-8")
    assert html.count('<meta name="description"') == 1
    assert html.count('<meta property="og:title"') == 1
    assert html.count('<meta property="og:description"') == 1
    assert html.count('<link rel="canonical"') == 1
    assert 'content="IAOGPT · Chat federativo abierto"' in html
    assert 'content="index,follow,max-image-preview:large"' in html
    assert '"@type":"WebApplication"' in html


def test_public_invitation_rss_and_atom_dates_match_current_feed():
    rss = ET.parse(ROOT / "web" / "invitation-feed.xml").getroot()
    assert rss.findtext("./channel/lastBuildDate") == "Mon, 28 Dec 2026 00:00:00 GMT"

    atom = ET.parse(ROOT / "web" / "invitation-atom.xml").getroot()
    ns = {"atom": "http://www.w3.org/2005/Atom"}
    assert atom.findtext("atom:updated", namespaces=ns) == "2026-12-28T00:00:00Z"
    entry = atom.find("atom:entry", ns)
    assert entry is not None
    assert entry.findtext("atom:updated", namespaces=ns) == "2026-12-28T00:00:00Z"
