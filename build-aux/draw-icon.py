#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-3.0-or-later
"""Draws the Sésame icon: the doors are the halves of the arched doorway,
turned on their hinges and projected, with the panel, the knob and the card
chip drawn on them flat first, so that all share one perspective.

Usage: build-aux/draw-icon.py [ANGLE] > data/icons/hicolor/scalable/apps/io.github.mguaylam.Sesame.svg
"""
import math, sys

CX, CY, R = 64, 58, 34          # the doorway's arch
BOTTOM = 112
ANGLE = math.radians(float(sys.argv[1]) if len(sys.argv) > 1 else 34)
D = 70                           # viewer distance
HORIZON = 62

def project(hinge, side, x, y):
    """x, y on the closed leaf; side is +1 for the left leaf, -1 for the right."""
    d = abs(x - hinge)
    z = d * math.sin(ANGLE)
    f = D / (D + z)
    return hinge + side * d * math.cos(ANGLE) * f, HORIZON + (y - HORIZON) * f

def arc_y(x, r=R):
    return CY - math.sqrt(max(r * r - (x - CX) ** 2, 0))

def path(points, close=True):
    s = 'M' + ' L'.join(f'{x:.2f} {y:.2f}' for x, y in points)
    return s + ('Z' if close else '')

def leaf(hinge, side):
    # The closed leaf: hinge from the bottom up, the arch to the middle,
    # then down the middle.
    pts = [(hinge, BOTTOM), (hinge, CY)]
    for i in range(1, 41):
        x = hinge + side * (R * i / 40)
        pts.append((x, arc_y(x)))
    pts.append((CX, BOTTOM))
    return [project(hinge, side, x, y) for x, y in pts]

def panel(hinge, side):
    a, b = hinge + side * 6, CX - side * 5
    pts = [(a, 104)]
    for i in range(0, 41):
        x = a + (b - a) * i / 40
        pts.append((x, arc_y(x, R - 8) + 2))
    pts.append((b, 104))
    return [project(hinge, side, x, y) for x, y in pts]

def quad(hinge, side, x0, x1, y0, y1):
    return [project(hinge, side, x, y) for x, y in ((x0, y0), (x1, y0), (x1, y1), (x0, y1))]

def circle(cx, cy, r, start=0, end=360, steps=24):
    return [(cx + r * math.cos(math.radians(a)), cy + r * math.sin(math.radians(a)))
            for a in (start + (end - start) * i / steps for i in range(steps + 1))]

L, Rt = (30, 1), (98, -1)
left, right = leaf(*L), leaf(*Rt)
free_l, free_r = left[-1], right[-1]

# The chip on the right leaf, in the middle of its panel and at the lock's height,
# with the contacts of a real one: three columns, the outer ones in three
# pads, the middle one in two.
cx0, cx1, cy0, cy1 = 75, 86, 70.5, 81.5
w, h = cx1 - cx0, cy1 - cy0
lines = [((cx0 + w / 3, cy0), (cx0 + w / 3, cy1)), ((cx0 + 2 * w / 3, cy0), (cx0 + 2 * w / 3, cy1)),
         ((cx0, cy0 + h / 3), (cx0 + w / 3, cy0 + h / 3)), ((cx0, cy0 + 2 * h / 3), (cx0 + w / 3, cy0 + 2 * h / 3)),
         ((cx0 + 2 * w / 3, cy0 + h / 3), (cx1, cy0 + h / 3)), ((cx0 + 2 * w / 3, cy0 + 2 * h / 3), (cx1, cy0 + 2 * h / 3)),
         ((cx0 + w / 3, cy0 + h / 2), (cx0 + 2 * w / 3, cy0 + h / 2))]
contacts = ' '.join(path([project(*Rt, *a), project(*Rt, *b)], close=False) for a, b in lines)


def rounded(x0, x1, y0, y1, r):
    corners = ((x1 - r, y0 + r, 270), (x1 - r, y1 - r, 0), (x0 + r, y1 - r, 90), (x0 + r, y0 + r, 180))
    return [p for cx, cy, a in corners for p in circle(cx, cy, r, a, a + 90, 6)]

chip = [project(*Rt, x, y) for x, y in rounded(cx0, cx1, cy0, cy1, 2.4)]

# The lock on the left leaf: a plate with rounded ends and a keyhole.
def on_left(points):
    return [project(*L, x, y) for x, y in points]

px, top, bottom, half = 56.5, 70.5, 81.5, 2.6
plate = on_left(circle(px, top, half, 180, 360) + circle(px, bottom, half, 0, 180))
keyhole = on_left(circle(px, 75, 1.25, 120, 420) + [(px + .9, 78.6), (px - .9, 78.6)])

# The floor inside: boards running away from the threshold to the
# vanishing point, fading into the light at the back.
FAR = 90
def toward_vp(x, y=BOTTOM, to=FAR):
    t = (y - to) / (y - HORIZON)
    return x + (CX - x) * t, to

board_lines = ' '.join(
    path([(x, BOTTOM), toward_vp(x)], close=False) for x in (30 + 68 * i / 7 for i in range(1, 7)))
# Ends of boards, staggered, along lines parallel to the threshold.
def across(y, x):
    """The floor point at height y on the board line that starts at x."""
    return toward_vp(x, BOTTOM, y)
joints = []
for row, y in enumerate((106, 99.5, 94)):
    for i in range(7):
        if (i + row) % 2 == 0:
            a, b = across(y, 30 + 68 * i / 7), across(y, 30 + 68 * (i + 1) / 7)
            joints.append(path([a, b], close=False))
board_joints = ' '.join(joints)

print(f'''<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128">
  <defs>
    <linearGradient id="stone" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#e3c9ae"/>
      <stop offset="1" stop-color="#cdab8f"/>
    </linearGradient>
    <linearGradient id="lip" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#986a44"/>
      <stop offset=".5" stop-color="#b5835a"/>
      <stop offset="1" stop-color="#986a44"/>
    </linearGradient>
    <radialGradient id="glow" cx="64" cy="78" r="44" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#fffbe0"/>
      <stop offset=".35" stop-color="#f9f06b"/>
      <stop offset="1" stop-color="#f5c211"/>
    </radialGradient>
    <linearGradient id="door" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#62a0ea"/>
      <stop offset="1" stop-color="#1c71d8"/>
    </linearGradient>
    <linearGradient id="shade-left" x1="30" y1="0" x2="{free_l[0]:.1f}" y2="0" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#000" stop-opacity="0"/>
      <stop offset="1" stop-color="#000" stop-opacity=".2"/>
    </linearGradient>
    <linearGradient id="shade-right" x1="98" y1="0" x2="{free_r[0]:.1f}" y2="0" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#000" stop-opacity="0"/>
      <stop offset="1" stop-color="#000" stop-opacity=".1"/>
    </linearGradient>
    <linearGradient id="floor" x1="0" y1="{FAR}" x2="0" y2="{BOTTOM}" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#f9f06b" stop-opacity="0"/>
      <stop offset=".45" stop-color="#e8b86b"/>
      <stop offset="1" stop-color="#c88c4e"/>
    </linearGradient>
    <linearGradient id="seams" x1="0" y1="{FAR}" x2="0" y2="{BOTTOM}" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#865e3c" stop-opacity="0"/>
      <stop offset="1" stop-color="#865e3c" stop-opacity=".7"/>
    </linearGradient>
    <linearGradient id="gold" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#f9f06b"/>
      <stop offset="1" stop-color="#e5a50a"/>
    </linearGradient>
    <clipPath id="doorway">
      <path d="M29 112V58a35 35 0 0 1 70 0v54z"/>
    </clipPath>
    <clipPath id="frame">
      <path d="M18 112V58a46 46 0 0 1 92 0v54z"/>
    </clipPath>
  </defs>
  <path d="M18 118V64a46 46 0 0 1 92 0v54z" fill="url(#lip)"/>
  <path d="M18 112V58a46 46 0 0 1 92 0v54z" fill="url(#stone)"/>
  <g clip-path="url(#frame)" fill="#b5835a" fill-opacity=".45">
    <path d="M57 10h14l-2 15h-10z"/>
    <path d="M18 70h12v3H18zM98 70h12v3H98zM18 92h12v3H18zM98 92h12v3H98z"/>
  </g>
  <path d="M33.2 43.6l-11-5M94.8 43.6l11-5M42.1 32l-7.6-9.2M85.9 32l7.6-9.2" stroke="#b5835a" stroke-opacity=".55" stroke-width="2.4"/>
  <path d="M30 112V58a34 34 0 0 1 68 0v54z" fill="url(#glow)"/>
  <g clip-path="url(#doorway)">
    <rect x="29" y="{FAR}" width="70" height="{BOTTOM - FAR}" fill="url(#floor)"/>
    <path d="{board_lines} {board_joints}" stroke="url(#seams)" stroke-width=".8" fill="none"/>
  </g>
  <!-- The frame is in front of the doors, and hides what they show past it.
       The doors reach a little behind the stone, so that no light shows
       between them and its edge. -->
  <g clip-path="url(#doorway)">
  <path d="M29 112V40h2v72zM97 112V40h2v72z" fill="url(#door)"/>
  <path d="{path(left)}" fill="url(#door)"/>
  <path d="{path(left)}" fill="url(#shade-left)"/>
  <path d="{path(panel(*L))}" fill="none" stroke="#1a5fb4" stroke-opacity=".6" stroke-width="1.8" stroke-linejoin="round"/>
  <path d="{path(plate)}" fill="url(#gold)"/>
  <path d="{path(keyhole)}" fill="#865e3c"/>
  <path d="{path(right)}" fill="url(#door)"/>
  <path d="{path(right)}" fill="url(#shade-right)"/>
  <path d="{path(panel(*Rt))}" fill="none" stroke="#1a5fb4" stroke-opacity=".6" stroke-width="1.8" stroke-linejoin="round"/>
  <path d="{path(chip)}" fill="url(#gold)"/>
  <path d="{contacts}" stroke="#c88800" stroke-width=".9" fill="none"/>
  </g>
  <!-- The edge of the stone, all on the stone's side of the doorway. -->
  <path d="M29 112V58a35 35 0 0 1 70 0v54" fill="none" stroke="#a47552" stroke-width="2"/>
</svg>''')
