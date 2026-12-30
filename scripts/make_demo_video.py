# -*- coding: utf-8 -*-
"""把 docs/demo 下的截图 + TTS 旁白合成为 ShareGuard 演示视频（~/ShareGuard/demo.mp4）。

前置：
- docs/demo/s1_sample.png / s2_review.png / s3_report.png（用 Chrome 无头打开 ?demo=xxx 截图）
- docs/demo/a0.wav ... a5.wav（中文 TTS 旁白）
用法：python scripts/make_demo_video.py
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "docs" / "demo"
CLIPS = DEMO / "clips"
FFMPEG = r"D:\Tools\ffmpeg\ffmpeg.exe"
FFPROBE = r"D:\Tools\ffmpeg\ffprobe.exe"
FONT_DIR = Path(r"C:\Windows\Fonts")
FONT_REG = "msyh.ttc"
FONT_BOLD = "msyhbd.ttc"

# 每场：audio、类型（img/card）、图片来源与裁剪 y、字幕、卡片文字
SCENES = [
    {"audio": "a0.wav", "type": "card", "title": "ShareGuard", "sub": "分享前隐私体检台 · App + Agent",
     "sub2": "本地离线 · 先体检，后分享   |   AICD Global Hackathon 2027 参赛作品", "cap": ""},
    {"audio": "a1.wav", "type": "img", "img": "s1_sample.png", "crop_y": 0,
     "cap": "① 放入要对外分享的文档：粘贴 / 选文件 / 一键载入示例"},
    {"audio": "a2.wav", "type": "img", "img": "s2_review.png", "crop_y": 0,
     "cap": "② Agent 五步体检：读文档 → 规则扫描 → 风险研判 → 给建议（不擅自导出）"},
    {"audio": "a3.wav", "type": "img", "img": "s2_review.png", "crop_y": 1400,
     "cap": "③ 逐条人工确认：占位替换 / 打码 / 删除 / 保留（需复核）"},
    {"audio": "a4.wav", "type": "img", "img": "s3_report.png", "crop_y": 2280,
     "cap": "④ 一键生成脱敏副本 + 可归档的审计报告：原文不出本机"},
    {"audio": "a5.wav", "type": "card", "title": "本地 · 可解释 · 可审计",
     "sub": "ShareGuard — 分享前隐私体检台", "sub2": "github.com/bpdmt/ShareGuard", "cap": ""},
]


def run(cmd, cwd=None):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode != 0:
        sys.stderr.write("CMD FAILED: " + " ".join(cmd) + "\n" + r.stderr[-1500:] + "\n")
        raise SystemExit(1)


def fxpath(p: Path) -> str:
    """ffmpeg filtergraph 中的 Windows 路径：正斜杠 + 冒号转义。"""
    return str(p).replace("\\", "/").replace(":", "\\:")


def duration(path: Path) -> float:
    r = subprocess.run([FFPROBE, "-v", "error", "-show_entries", "format=duration", "-of", "json", str(path)],
                       capture_output=True, text=True)
    return float(json.loads(r.stdout)["format"]["duration"])


def main():
    CLIPS.mkdir(parents=True, exist_ok=True)
    font = FONT_BOLD if (FONT_DIR / FONT_BOLD).exists() else FONT_REG
    assert (FONT_DIR / font).exists(), "找不到中文字体"
    clip_paths = []
    for i, sc in enumerate(SCENES):
        aud = DEMO / sc["audio"]
        dur = round(duration(aud) + 0.7, 2)
        out = CLIPS / f"scene{i}.mp4"
        clip_paths.append(out)
        audio_f = f"[1:a]adelay=350|350,apad=pad_dur=0.35[a]"
        if sc["type"] == "img":
            cap_file = DEMO / f"cap{i}.txt"
            cap_file.write_text(sc["cap"], encoding="utf-8")
            vf = (f"[0:v]crop=1920:1080:0:{sc['crop_y']},scale=1920:1080,"
                  f"drawtext=fontfile='{font}':textfile='{fxpath(cap_file)}':fontsize=34:fontcolor=white:"
                  f"box=1:boxcolor=black@0.62:boxborderw=16:x=(w-text_w)/2:y=h-112[v];{audio_f}")
            cmd = [FFMPEG, "-y", "-loop", "1", "-framerate", "30", "-i", str(DEMO / sc["img"]), "-i", str(aud),
                   "-filter_complex", vf, "-map", "[v]", "-map", "[a]", "-t", str(dur),
                   "-c:v", "libx264", "-pix_fmt", "yuv420p", "-preset", "veryfast", "-r", "30",
                   "-c:a", "aac", "-b:a", "128k", "-ar", "44100", "-ac", "2", str(out)]
            run(cmd, cwd=str(FONT_DIR))
        else:
            t1 = DEMO / f"title{i}.txt"
            t2 = DEMO / f"sub{i}.txt"
            t3 = DEMO / f"sub2_{i}.txt"
            t1.write_text(sc["title"], encoding="utf-8")
            t2.write_text(sc["sub"], encoding="utf-8")
            t3.write_text(sc["sub2"], encoding="utf-8")
            big = 84 if len(sc["title"]) <= 14 else 64
            vf = (f"[0:v]drawtext=fontfile='{font}':textfile='{fxpath(t1)}':fontsize={big}:fontcolor=white:"
                  f"x=(w-text_w)/2:y=400,"
                  f"drawtext=fontfile='{font}':textfile='{fxpath(t2)}':fontsize=44:fontcolor=0x93c5fd:"
                  f"x=(w-text_w)/2:y=560,"
                  f"drawtext=fontfile='{font}':textfile='{fxpath(t3)}':fontsize=28:fontcolor=0xcbd5e1:"
                  f"x=(w-text_w)/2:y=680[v];{audio_f}")
            cmd = [FFMPEG, "-y", "-f", "lavfi", "-i", f"color=c=0x0f172a:s=1920x1080:d={dur}:r=30", "-i", str(aud),
                   "-filter_complex", vf, "-map", "[v]", "-map", "[a]", "-t", str(dur),
                   "-c:v", "libx264", "-pix_fmt", "yuv420p", "-preset", "veryfast", "-r", "30",
                   "-c:a", "aac", "-b:a", "128k", "-ar", "44100", "-ac", "2", str(out)]
            run(cmd, cwd=str(FONT_DIR))
        print(f"scene{i}: {dur}s -> {out.name}")

    lst = CLIPS / "list.txt"
    lst.write_text("\n".join(f"file '{p.as_posix()}'" for p in clip_paths), encoding="utf-8")
    final = ROOT / "demo.mp4"
    run([FFMPEG, "-y", "-f", "concat", "-safe", "0", "-i", str(lst), "-c", "copy", str(final)])
    print("final:", final, f"{duration(final):.1f}s")


if __name__ == "__main__":
    main()

