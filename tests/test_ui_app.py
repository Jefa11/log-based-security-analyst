from streamlit.testing.v1 import AppTest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def test_app_smoke_loads_bundled_samples():
    app = AppTest.from_file(str(ROOT / "ui" / "app.py"), default_timeout=30)
    app.run()
    assert not app.exception

    run_buttons = [button for button in app.button if button.label == "Run Analysis"]
    assert run_buttons
    run_buttons[0].click().run()
    assert not app.exception
