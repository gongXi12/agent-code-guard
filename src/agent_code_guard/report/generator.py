from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from agent_code_guard.models import ScanResult


class ReportGenerator:
    """Generates HTML security scan reports."""

    def __init__(self, template_dir: Path | None = None):
        if template_dir is None:
            template_dir = Path(__file__).parent / "templates"
        self.env = Environment(loader=FileSystemLoader(str(template_dir)), autoescape=True)

    def generate(self, result: ScanResult, output_path: Path) -> None:
        """Generate HTML report from scan result."""
        template = self.env.get_template("report.html")
        html = template.render(result=result)

        output_path = Path(output_path)
        output_path.write_text(html, encoding="utf-8")
