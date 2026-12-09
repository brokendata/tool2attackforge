"""Render recorded sample CLI output as GIF/PNG. Optional dependency: Pillow."""
from pathlib import Path
import argparse
import json
import textwrap

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--font', help='Optional monospace TrueType font')
    args = parser.parse_args()
    candidates = [args.font] if args.font else ['/System/Library/Fonts/Menlo.ttc', '/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf']
    font = next((ImageFont.truetype(path, 18) for path in candidates if path and Path(path).is_file()), ImageFont.load_default(size=18))
    small = next((ImageFont.truetype(path, 14) for path in candidates if path and Path(path).is_file()), ImageFont.load_default(size=14))
    media = ROOT / 'docs' / 'media'
    transcripts = json.loads((media / 'transcripts.json').read_text())
    for source, data in transcripts.items():
        command = '$ ' + data['command']
        output = []
        for line in data['output'].splitlines():
            output.extend(textwrap.wrap(line, width=96, subsequent_indent='  ', replace_whitespace=False) or [''])
        height = max(450, 150 + len(command.splitlines()) * 28 + len(output) * 26)
        def frame(typed, visible):
            canvas = Image.new('RGB', (1120, height), '#111820')
            draw = ImageDraw.Draw(canvas)
            draw.rounded_rectangle((0, 0, 1119, height-1), radius=15, outline='#364455', width=2)
            draw.rounded_rectangle((1, 1, 1118, 49), radius=14, fill='#202b37')
            draw.rectangle((1, 28, 1118, 49), fill='#202b37')
            for i, color in enumerate(('#ef7a79', '#e9c06b', '#74c596')):
                draw.ellipse((20+i*22, 20, 31+i*22, 31), fill=color)
            draw.text((102, 15), f'tool2attackforge / {source}', font=font, fill='#e7edf4')
            y = 76
            for line in typed.splitlines():
                draw.text((25, y), line, font=font, fill='#8edbc3')
                y += 28
            y += 15
            for line in visible:
                draw.text((25, y), line, font=font, fill='#8edbc3' if line.startswith('$ ') else '#f0cc7e' if 'WARNING' in line else '#e2e8f1')
                y += 26
            draw.line((25, height-48, 1095, height-48), fill='#354454')
            draw.text((25, height-34), 'Synthetic sample data | Replays actual converter output | No live scan performed', font=small, fill='#a5b5c8')
            return canvas
        frames, durations = [], []
        for progress in range(0, len(command), 10):
            frames.append(frame(command[:progress] + '_', []))
            durations.append(45)
        frames.append(frame(command, [])); durations.append(250)
        for count in range(1, len(output)+1):
            frames.append(frame(command, output[:count])); durations.append(220)
        final = frame(command, output)
        frames.append(final); durations.append(2800)
        final.save(media / f'{source}.png', optimize=True)
        frames[0].save(media / f'{source}.gif', save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True)
        print(f'Rendered {source}: {len(frames)} frames')


if __name__ == '__main__':
    main()
