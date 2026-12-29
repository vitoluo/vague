import re
import shutil
from pathlib import Path

try:
    from PIL import Image
    import resvg_py
except ModuleNotFoundError as error:
    raise SystemExit("请先安装依赖：python -m pip install resvg-py pillow") from error


project_root = Path(__file__).resolve().parent.parent
source_svg = project_root / "assets" / "icons" / "white.svg"
output_png = project_root / "icons" / "app.png"
secondary_png = project_root / "assets" / "app.png"
output_macos_png = project_root / "icons" / "app-macos.png"
output_ico = project_root / "icons" / "app.ico"
source_canvas_size = 512
source_body_size = 500
png_size = 512
macos_png_size = 1024
macos_body_size = 824
ico_sizes = ((16, 16), (32, 32), (64, 64), (128, 128), (256, 256))


def build_macos_svg(raw_svg: str) -> str:
    match = re.search(r"<svg[^>]*>(.*)</svg>", raw_svg, flags=re.DOTALL)
    if match is None:
        raise ValueError("SVG 源文件格式无效，未找到 <svg> 根节点")

    scale = macos_body_size / source_body_size
    offset = (macos_png_size - source_canvas_size * scale) / 2
    inner = match.group(1)
    return (
        f'<svg width="{macos_png_size}" height="{macos_png_size}" '
        f'viewBox="0 0 {macos_png_size} {macos_png_size}" fill="none" '
        f'xmlns="http://www.w3.org/2000/svg">\n'
        f'  <g transform="translate({offset:.4f} {offset:.4f}) scale({scale:.6f})">\n'
        f"{inner}\n"
        f"  </g>\n"
        f"</svg>"
    )


def main() -> None:
    if not source_svg.exists():
        raise FileNotFoundError(f"找不到 SVG 源文件：{source_svg}")

    output_png.parent.mkdir(parents=True, exist_ok=True)
    secondary_png.parent.mkdir(parents=True, exist_ok=True)

    # 1. 用 resvg-py 渲染 SVG → PNG（替代 cairosvg）
    png_bytes = resvg_py.svg_to_bytes(
        svg_path=str(source_svg),
        width=png_size,
        height=png_size,
    )
    output_png.write_bytes(png_bytes)
    shutil.copyfile(output_png, secondary_png)

    # 2. 按 macOS Big Sur+ 规范生成 1024×1024 图标（主体 824×824，四周留白 100px，保留 n=3 圆角）
    macos_svg = build_macos_svg(source_svg.read_text(encoding="utf-8"))
    macos_png_bytes = resvg_py.svg_to_bytes(
        svg_string=macos_svg,
        width=macos_png_size,
        height=macos_png_size,
    )
    output_macos_png.write_bytes(macos_png_bytes)

    # 3. ICO 部分完全不变，继续用 Pillow 生成多分辨率图标
    with Image.open(output_png) as image:
        image = image.convert("RGBA")
        image.save(output_ico, format="ICO", sizes=ico_sizes)

    print(f"已生成 PNG：{output_png}、{secondary_png}，尺寸：{png_size}×{png_size}")
    print(f"已生成 macOS PNG：{output_macos_png}，尺寸：{macos_png_size}×{macos_png_size}（主体 {macos_body_size}×{macos_body_size}）")
    print(f"已生成 ICO：{output_ico}，尺寸：{', '.join(f'{w}×{h}' for w, h in ico_sizes)}")


if __name__ == "__main__":
    main()
