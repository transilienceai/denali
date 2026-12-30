"""Studio for the sign-in page's objects: one camera, one light, one palette.

usage: python -I studio.py <out_dir> <size> <samples> <name> [<name> ...]

Lilac-white is the customer's own, orange is what needs their attention, ink is
the place it happens in. The camera, the light and the palette are the same as
for BrandMonitor's sign-in page, so that the two look like one family.
"""

import math
import os
import sys
import time

import bpy  # first: it provides bmesh and mathutils

# isort: split
import bmesh
import numpy as np
from mathutils import Matrix, Vector

OUT, SIZE, SAMPLES = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
NAMES = sys.argv[4:]
WALL = float(os.environ.get("WALL", "1.7"))
TURN = os.environ.get("TURN")


# ---------------------------------------------------------------- palette
def srgb(hex_):
    h = hex_.lstrip("#")
    c = [int(h[i : i + 2], 16) / 255 for i in (0, 2, 4)]
    return tuple(x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4 for x in c) + (1.0,)


LILAC, PALE, VIOLET, DEEP = "#EDE5FF", "#F8F5FF", "#8560DC", "#4C318A"
ORANGE, INK, MID = "#F2740A", "#17141F", "#C2ABF7"

_mats = {}


def mat(hex_, rough=0.42, coat=0.35, metal=0.0, sss=0.0, emit=0.0, coat_rough=0.12):
    key = (hex_, rough, coat, metal, sss, emit)
    if key in _mats:
        return _mats[key]
    m = bpy.data.materials.new(f"m{len(_mats)}")
    m.use_nodes = True
    b = m.node_tree.nodes["Principled BSDF"]
    b.inputs["Base Color"].default_value = srgb(hex_)
    b.inputs["Roughness"].default_value = rough
    b.inputs["Metallic"].default_value = metal
    b.inputs["Coat Weight"].default_value = coat
    b.inputs["Coat Roughness"].default_value = coat_rough
    if sss:
        b.inputs["Subsurface Weight"].default_value = sss
        b.inputs["Subsurface Radius"].default_value = (0.2, 0.12, 0.25)
        b.inputs["Subsurface Scale"].default_value = 0.12
    if emit:
        b.inputs["Emission Color"].default_value = srgb(hex_)
        b.inputs["Emission Strength"].default_value = emit
    _mats[key] = m
    return m


def lilac(**k):
    return mat(LILAC, **{"rough": 0.45, "coat": 0.3, "sss": 0.08, **k})


def orange(**k):
    return mat(ORANGE, **{"rough": 0.38, "coat": 0.42, **k})


def violet(**k):
    return mat(VIOLET, **{"rough": 0.4, "coat": 0.4, **k})


def ink(**k):
    return mat(INK, **{"rough": 0.3, "coat": 0.7, **k})


# --------------------------------------------------------------- geometry
def link(ob, material=None, parent=None, loc=None, rot=None, scale=None, smooth=True):
    if ob.name not in bpy.context.scene.collection.objects:
        bpy.context.scene.collection.objects.link(ob)
    if material:
        ob.data.materials.clear()
        ob.data.materials.append(material)
    if smooth and ob.type == "MESH":
        ob.data.polygons.foreach_set("use_smooth", [True] * len(ob.data.polygons))
    if loc is not None:
        ob.location = loc
    if rot is not None:
        ob.rotation_euler = [math.radians(a) for a in rot]
    if scale is not None:
        ob.scale = scale if hasattr(scale, "__len__") else (scale,) * 3
    if parent:
        ob.parent = parent
    return ob


def empty(parent=None, loc=(0, 0, 0), rot=(0, 0, 0), scale=1.0):
    e = bpy.data.objects.new("e", None)
    bpy.context.scene.collection.objects.link(e)
    e.location, e.scale = loc, (scale,) * 3
    e.rotation_euler = [math.radians(a) for a in rot]
    if parent:
        e.parent = parent
    return e


def round_rect(w, h, r, n=10):
    pts = []
    for cx, cy, a0 in (
        (w / 2 - r, h / 2 - r, 0),
        (-w / 2 + r, h / 2 - r, 90),
        (-w / 2 + r, -h / 2 + r, 180),
        (w / 2 - r, -h / 2 + r, 270),
    ):
        for i in range(n + 1):
            a = math.radians(a0 + 90 * i / n)
            pts.append((cx + r * math.cos(a), cy + r * math.sin(a)))
    return pts


def plate(
    outlines, depth, bevel, material, parent=None, loc=(0, 0, 0), rot=(0, 0, 0), scale=1.0, res=6
):
    """Extrudes flat outlines in the XZ plane, facing -Y, with soft edges.

    The first one is solid, the rest are holes.
    """
    cu = bpy.data.curves.new("c", "CURVE")
    cu.dimensions = "2D"
    cu.fill_mode = "BOTH"
    cu.extrude = max(depth / 2 - bevel, 0.0001)
    cu.bevel_depth = bevel
    cu.bevel_resolution = res
    cu.offset = -bevel
    for pts in outlines:
        sp = cu.splines.new("POLY")
        sp.points.add(len(pts) - 1)
        for p, (x, y) in zip(sp.points, pts, strict=True):
            p.co = (x, y, 0, 1)
        sp.use_cyclic_u = True
    tmp = bpy.data.objects.new("t", cu)
    bpy.context.scene.collection.objects.link(tmp)
    dg = bpy.context.evaluated_depsgraph_get()
    me = bpy.data.meshes.new_from_object(tmp.evaluated_get(dg))
    bpy.data.objects.remove(tmp)
    me.transform(Matrix.Rotation(math.radians(90), 4, "X"))
    ob = bpy.data.objects.new("plate", me)
    link(ob, material, parent, loc, rot, scale)
    sharp(ob)
    return ob


def sharp(ob, angle=38):
    """Smooth shading that keeps real edges."""
    ob.data.set_sharp_from_angle(angle=math.radians(angle))


def slab(w, h, d, r, material, bevel=0.04, **k):
    return plate([round_rect(w, h, r)], d, bevel, material, **k)


def tube(
    points,
    radius,
    material,
    parent=None,
    cyclic=False,
    res=12,
    taper=None,
    loc=(0, 0, 0),
    rot=(0, 0, 0),
    kind="NURBS",
):
    cu = bpy.data.curves.new("t", "CURVE")
    cu.dimensions = "3D"
    cu.bevel_depth = radius
    cu.bevel_resolution = res
    cu.use_fill_caps = True
    cu.resolution_u = 24
    sp = cu.splines.new(kind)
    sp.points.add(len(points) - 1)
    for i, (p, c) in enumerate(zip(sp.points, points, strict=True)):
        p.co = (*c, 1)
        p.radius = taper[i] if taper else 1.0
    if kind == "NURBS":
        sp.order_u = min(4, len(points))
        sp.use_endpoint_u = not cyclic
    sp.use_cyclic_u = cyclic
    ob = bpy.data.objects.new("tube", cu)
    bpy.context.scene.collection.objects.link(ob)
    dg = bpy.context.evaluated_depsgraph_get()
    me = bpy.data.meshes.new_from_object(ob.evaluated_get(dg))
    bpy.data.objects.remove(ob)
    ob = bpy.data.objects.new("tube", me)
    return link(ob, material, parent, loc, rot)


def ball(r, material, parent=None, loc=(0, 0, 0), scale=(1, 1, 1), rot=(0, 0, 0)):
    me = bpy.data.meshes.new("b")
    bm = bmesh.new()
    bmesh.ops.create_uvsphere(bm, u_segments=64, v_segments=40, radius=r)
    bm.to_mesh(me)
    bm.free()
    return link(bpy.data.objects.new("ball", me), material, parent, loc, rot, scale)


def lathe(
    profile, material, parent=None, loc=(0, 0, 0), rot=(0, 0, 0), seg=128, scale=1.0, keep=38
):
    """Turns a (radius, height) profile around Z."""
    verts, faces = [], []
    for r, z in profile:
        for i in range(seg):
            a = 2 * math.pi * i / seg
            verts.append((r * math.cos(a), r * math.sin(a), z))
    for j in range(len(profile) - 1):
        for i in range(seg):
            k = (i + 1) % seg
            faces.append((j * seg + i, j * seg + k, (j + 1) * seg + k, (j + 1) * seg + i))
    me = bpy.data.meshes.new("l")
    me.from_pydata(verts, [], faces)
    bm = bmesh.new()
    bm.from_mesh(me)
    bmesh.ops.remove_doubles(bm, verts=bm.verts, dist=1e-5)
    bmesh.ops.recalc_face_normals(bm, faces=bm.faces)
    bm.to_mesh(me)
    bm.free()
    ob = link(bpy.data.objects.new("lathe", me), material, parent, loc, rot, scale)
    sharp(ob, keep)
    return ob


def arc(cx, cy, r, a0, a1, n=8):
    return [
        (
            cx + r * math.cos(math.radians(a0 + (a1 - a0) * i / n)),
            cy + r * math.sin(math.radians(a0 + (a1 - a0) * i / n)),
        )
        for i in range(n + 1)
    ]


def poly(
    verts,
    faces,
    material,
    thickness=0.03,
    bevel=0.01,
    parent=None,
    loc=(0, 0, 0),
    rot=(0, 0, 0),
    offset=0.0,
):
    """A folded sheet: thin, with softened edges."""
    me = bpy.data.meshes.new("p")
    me.from_pydata(verts, [], faces)
    ob = link(bpy.data.objects.new("poly", me), material, parent, loc, rot, smooth=False)
    so = ob.modifiers.new("s", "SOLIDIFY")
    so.thickness, so.offset = thickness, offset
    be = ob.modifiers.new("b", "BEVEL")
    be.width, be.segments, be.limit_method = bevel, 3, "ANGLE"
    return ob


# ------------------------------------------------- shapes from distance fields
def field_mesh(f, lo, hi, step, material, parent=None, loc=(0, 0, 0), rot=(0, 0, 0), scale=1.0):
    from skimage.measure import marching_cubes

    ax = [np.arange(lo[i], hi[i] + step, step, dtype=np.float32) for i in range(3)]
    X, Y, Z = np.meshgrid(*ax, indexing="ij")
    v, fc, _, _ = marching_cubes(f(X, Y, Z), 0.0, spacing=(step,) * 3)
    v += np.array(lo)
    me = bpy.data.meshes.new("f")
    me.from_pydata(v.tolist(), [], fc[:, ::-1].tolist())
    me.update()
    return link(bpy.data.objects.new("field", me), material, parent, loc, rot, scale)


def smin(a, b, k):
    h = np.clip(0.5 + 0.5 * (b - a) / k, 0, 1)
    return b * (1 - h) + a * h - k * h * (1 - h)


def smax(a, b, k):
    return -smin(-a, -b, k)


def ell(X, Y, Z, c, r):
    x, y, z = (X - c[0]) / r[0], (Y - c[1]) / r[1], (Z - c[2]) / r[2]
    k0 = np.sqrt(x * x + y * y + z * z) + 1e-6
    k1 = np.sqrt((x / r[0]) ** 2 + (y / r[1]) ** 2 + (z / r[2]) ** 2) + 1e-6
    return k0 * (k0 - 1) / k1


# ---------------------------------------------------------------- objects
def box(X, Y, Z, c, half, r):
    """How far a point is from a box with round edges."""
    q = [np.abs(P - m) - h + r for P, m, h in zip((X, Y, Z), c, half, strict=True)]
    out = np.sqrt(sum(np.maximum(a, 0) ** 2 for a in q))
    return out + np.minimum(np.maximum(np.maximum(q[0], q[1]), q[2]), 0) - r


def sparkle(r, waist=0.14, blunt=0.1):
    """The four-pointed star that stands for AI."""
    pts = []
    for k in range(4):
        a, b = math.radians(90 - 90 * k), math.radians(-90 * k)
        p, q = (r * math.cos(a), r * math.sin(a)), (r * math.cos(b), r * math.sin(b))
        m = ((p[0] + q[0]) * waist, (p[1] + q[1]) * waist)
        for t in np.linspace(blunt, 1 - blunt, 14):
            pts.append(
                tuple((1 - t) ** 2 * p[i] + 2 * t * (1 - t) * m[i] + t * t * q[i] for i in (0, 1))
            )
    return pts[::-1]


def circle(r, x=0.0, y=0.0, n=64):
    return [
        (x + r * math.cos(a), y + r * math.sin(a))
        for a in np.linspace(0, 2 * math.pi, n, endpoint=False)
    ]


def agents(root):
    """An agent. Its eyes and its antenna show that it is awake."""
    g = empty(root, loc=(0, 0, 0.12))
    field_mesh(
        lambda X, Y, Z: box(X, Y, Z, (0, 0, 0.3), (1.28, 0.86, 0.98), 0.5),
        (-1.4, -1, -0.8),
        (1.4, 1, 1.4),
        0.025,
        lilac(),
        g,
    )
    slab(
        1.98,
        1.22,
        0.16,
        0.46,
        ink(rough=0.16, coat=1.0),
        parent=g,
        loc=(0, -0.83, 0.3),
        bevel=0.06,
        res=10,
    )
    for s in (-1, 1):
        slab(
            0.26,
            0.5,
            0.1,
            0.13,
            orange(emit=0.55),
            parent=g,
            loc=(s * 0.42, -0.93, 0.38),
            bevel=0.04,
            res=8,
        )
        lathe(
            [
                (0, 0),
                (0.42, 0),
                *arc(0.42, 0.08, 0.08, -90, 0, 6),
                (0.5, 0.2),
                *arc(0.42, 0.2, 0.08, 0, 90, 6),
                (0, 0.28),
            ],
            violet(),
            g,
            loc=(s * 1.24, 0, 0.3),
            rot=(0, s * 90, 0),
        )
    tube([(-0.2, -0.92, -0.06), (0, -0.93, -0.13), (0.2, -0.92, -0.06)], 0.035, mat(MID), g)
    tube([(0, 0, 1.2), (0, 0, 1.68)], 0.07, violet(), g, kind="POLY")
    ball(0.21, orange(), g, (0, 0, 1.78))
    lathe([(0, -0.95), (0.62, -0.95), (0.62, -0.62), (0, -0.62)], violet(), g)

    def chest(X, Y, Z):
        return smax(ell(X, Y, Z, (0, 0.05, -1.75), (1.28, 0.8, 1.0)), -(Z + 1.72), 0.12)

    field_mesh(chest, (-1.45, -1, -1.9), (1.45, 1, -0.6), 0.025, lilac(), g)
    ball(0.12, orange(), g, (0.44, -0.62, -1.3), (1, 0.6, 1))


def shadow(root):
    """Shadow AI: something is in the house, and it brought an app."""

    def ghost(X, Y, Z):
        a = np.arctan2(Y, X)
        flare = (
            1.06 + 0.13 * np.clip(-Z - 0.1, 0, 2) + 0.05 * np.clip(-Z - 0.3, 0, 1.2) * np.cos(8 * a)
        )
        side = np.sqrt(X * X + (Y / 0.86) ** 2) - flare
        d = np.where(Z > 0.45, ell(X, Y, Z, (0, 0, 0.45), (1.06, 0.91, 1.12)), side)
        d = smax(d, -(Z + 1.42 + 0.17 * np.cos(8 * a)), 0.12)
        for s in (-1, 1):
            d = smin(d, ell(X, Y, Z, (s * 1.12, -0.32, -0.12 - 0.12 * s), (0.42, 0.3, 0.27)), 0.22)
        return d * 0.8

    g = empty(root, loc=(-0.1, 0, 0.05), rot=(0, -6, 0))
    field_mesh(ghost, (-1.75, -1.4, -1.8), (1.75, 1.4, 1.75), 0.026, lilac(sss=0.14), g)
    for s in (-1, 1):
        ball(0.17, ink(rough=0.12), g, (s * 0.34, -0.82, 0.62), (0.92, 0.5, 1.42), (0, 0, s * 14))
    ball(0.13, ink(rough=0.12), g, (0.0, -0.93, 0.2), (1.0, 0.45, 1.1))
    t = empty(root, loc=(0.86, -0.98, -0.62), rot=(0, 11, 0))
    slab(1.26, 1.26, 0.28, 0.34, orange(), parent=t, bevel=0.1, res=10)
    plate([sparkle(0.46)], 0.09, 0.02, mat("#FFF3E6"), t, (-0.05, -0.16, -0.05))
    plate([sparkle(0.18)], 0.09, 0.015, mat("#FFF3E6"), t, (0.34, -0.16, 0.34))


def wrench_shape():
    head = arc(0, 1.35, 0.56, -64, 50, 14)
    jaw = [
        (0.25, 1.86),
        (0.22, 1.76),
        (0.22, 1.4),
        *arc(0, 1.38, 0.22, -10, -170, 10),
        (-0.22, 1.4),
        (-0.22, 1.76),
        (-0.25, 1.86),
    ]
    left = arc(0, 1.35, 0.56, 130, 244, 14)
    return (
        head
        + jaw
        + left
        + [
            (-0.21, 0.76),
            (-0.19, -1.2),
            *arc(0, -1.2, 0.19, 180, 360, 10),
            (0.19, -1.2),
            (0.21, 0.76),
        ]
    )


def tools(root):
    """The agent's toolbox, with one tool in it that isn't on the list."""
    g = empty(root, loc=(0, 0, -0.6))
    slab(2.9, 1.36, 1.26, 0.2, lilac(), parent=g, bevel=0.1, res=8)
    slab(3.02, 0.26, 1.38, 0.12, violet(), parent=g, loc=(0, 0, 0.62), bevel=0.06, res=8)
    slab(2.62, 0.05, 1.0, 0.02, ink(rough=0.8, coat=0), parent=g, loc=(0, 0, 0.745), bevel=0.008)
    for s in (-1, 1):
        slab(0.34, 0.5, 0.1, 0.09, ink(), parent=g, loc=(s * 0.86, -0.68, 0.42), bevel=0.03)
    plate(
        [wrench_shape()],
        0.24,
        0.07,
        orange(),
        g,
        (0.52, -0.12, 1.02),
        rot=(0, 17, 0),
        scale=1.02,
        res=8,
    )
    d = empty(g, loc=(-0.62, 0.1, 1.05), rot=(0, -15, 0))
    lathe(
        [
            (0, 0.35),
            (0.2, 0.35),
            (0.27, 0.5),
            (0.25, 0.8),
            (0.28, 1.12),
            *arc(0.18, 1.12, 0.1, 0, 90, 5),
            (0, 1.22),
        ],
        violet(),
        d,
    )
    lathe([(0, -0.7), (0.075, -0.7), (0.075, 0.4), (0, 0.4)], mat(PALE, rough=0.25, coat=0.7), d)


def models(root):
    """A chip that thinks."""
    g = empty(root, rot=(0, 0, 0))
    pin = mat(MID, rough=0.3, coat=0.6)
    for k in range(4):
        side = empty(g, rot=(0, 90 * k, 0))
        for i in range(5):
            slab(
                0.2,
                0.62,
                0.13,
                0.06,
                pin,
                parent=side,
                loc=(-0.84 + 0.42 * i, 0.04, 1.3),
                bevel=0.03,
            )
    slab(2.5, 2.5, 0.42, 0.3, ink(rough=0.24, coat=0.9), parent=g, bevel=0.09, res=10)
    slab(1.86, 1.86, 0.12, 0.26, violet(), parent=g, loc=(0, -0.24, 0), bevel=0.04, res=8)
    plate([sparkle(0.78, 0.13)], 0.24, 0.05, orange(), g, (-0.06, -0.38, -0.06), res=8)
    plate([sparkle(0.25, 0.13)], 0.2, 0.03, mat("#FFF3E6"), g, (0.55, -0.36, 0.55), res=8)


def plugs(root):
    """What connects an agent to its tools."""
    g = empty(root, rot=(0, -32, 0), scale=1.22)
    body = [
        (0, -1.0),
        (0.24, -1.0),
        (0.3, -0.86),
        (0.34, -0.62),
        (0.62, -0.34),
        *arc(0.62, -0.24, 0.1, -60, 0, 5),
        (0.72, 0.18),
        *arc(0.62, 0.18, 0.1, 0, 90, 6),
        (0, 0.28),
    ]
    a = empty(g, loc=(-0.72, 0, 0), rot=(0, 90, 0))
    lathe(body, lilac(rough=0.35, coat=0.5), a)
    for s in (-1, 1):
        slab(
            0.17,
            0.72,
            0.2,
            0.06,
            ink(rough=0.16, coat=1.0),
            parent=a,
            loc=(s * 0.29, 0, 0.56),
            bevel=0.045,
        )
    b = empty(g, loc=(0.96, 0, 0), rot=(0, -90, 0))
    lathe([*body[:-1], (0.54, 0.28), (0.54, 0.2), (0, 0.2)], orange(), b)
    for s in (-1, 1):
        slab(
            0.22,
            0.05,
            0.26,
            0.02,
            ink(rough=0.7, coat=0),
            parent=b,
            loc=(s * 0.29, 0, 0.205),
            bevel=0.008,
        )
    tube(
        [
            (-1.68, 0, 0),
            (-1.95, 0, 0),
            (-2.2, 0.05, -0.12),
            (-2.28, 0.1, -0.5),
            (-2.05, 0.15, -0.85),
            (-1.6, 0.2, -0.95),
        ],
        0.125,
        violet(),
        g,
    )
    tube(
        [
            (1.92, 0, 0),
            (2.2, 0, 0),
            (2.45, 0.05, 0.12),
            (2.52, 0.1, 0.5),
            (2.3, 0.15, 0.85),
            (1.85, 0.2, 0.95),
        ],
        0.125,
        violet(),
        g,
    )


def badge(root):
    """An access badge that opens everything: the stars are the asterisk of a policy."""
    g = empty(root, loc=(0, 0, -0.42), rot=(0, 7, 0))
    slot = round_rect(0.5, 0.13, 0.06)
    slot = [(x, y + 1.05) for x, y in slot][::-1]
    plate([round_rect(1.96, 2.6, 0.26), slot], 0.16, 0.05, lilac(), g, res=8)
    slab(1.62, 0.56, 0.06, 0.13, orange(), parent=g, loc=(0, -0.1, -0.86), bevel=0.02)
    for i in (-1, 0, 1):
        for k in range(3):
            slab(
                0.3,
                0.075,
                0.03,
                0.036,
                mat("#FFF3E6"),
                parent=g,
                loc=(0.42 * i, -0.145, -0.86),
                rot=(0, 60 * k + 90, 0),
                bevel=0.01,
            )
    slab(1.0, 1.0, 0.06, 0.22, violet(), parent=g, loc=(0, -0.1, 0.28), bevel=0.02)

    def bust(X, Y, Z):
        head = ell(X, Y, Z, (0, 0, 0.18), (0.2, 0.12, 0.23))
        return np.minimum(
            head, smax(ell(X, Y, Z, (0, 0, -0.5), (0.38, 0.12, 0.42)), -(Z + 0.42), 0.04)
        )

    field_mesh(bust, (-0.5, -0.2, -0.5), (0.5, 0.2, 0.5), 0.012, mat(PALE), g, (0, -0.15, 0.28))
    slab(0.72, 0.1, 0.03, 0.05, mat(MID), parent=g, loc=(0, -0.09, -0.42), bevel=0.01)
    slab(0.3, 0.52, 0.1, 0.08, ink(rough=0.18), parent=g, loc=(0, -0.06, 1.24), bevel=0.03)
    for s in (-1, 1):
        pts = [
            (s * 0.04, -0.02, 1.45),
            (s * 0.3, 0.05, 1.86),
            (s * 0.66, 0.2, 2.32),
            (s * 0.5, 0.42, 2.72),
            (0, 0.5, 2.84),
        ]
        tube(pts, 0.085, orange(), g)


def barrier(root):
    """A guardrail that has come loose."""
    pale = mat(PALE, rough=0.4, coat=0.4)

    def board(parent, w, h, **k):
        b = empty(parent, **k)
        slab(w, h, 0.2, 0.1, pale, parent=b, bevel=0.05, res=8)
        n, s, e = 5, w / 5.0, 0.025
        for i in range(n):
            x, lean = -w / 2 + s * (i + 0.12), h * 0.62
            shape = [
                (x, -h / 2 + e),
                (x + s * 0.5, -h / 2 + e),
                (x + s * 0.5 + lean, h / 2 - e),
                (x + lean, h / 2 - e),
            ]
            lo, hi = -w / 2 + 0.06, w / 2 - 0.06
            shape = [(min(max(px, lo), hi), py) for px, py in shape]
            plate([shape], 0.05, 0.012, orange(), b, (0, -0.105, 0))
        return b

    for s in (-1, 1):
        slab(0.24, 2.5, 0.22, 0.08, lilac(), parent=root, loc=(s * 1.12, 0.16, -0.16), bevel=0.05)
        slab(0.5, 0.2, 1.3, 0.08, ink(), parent=root, loc=(s * 1.12, 0.1, -1.42), bevel=0.05)
        ball(0.2, orange(emit=0.35), root, (s * 1.12, 0.16, 1.26), (1, 1, 1.05))
        lathe([(0, 0), (0.17, 0), (0.17, 0.1), (0, 0.1)], ink(), root, loc=(s * 1.12, 0.16, 1.04))
    board(root, 3.2, 0.62, loc=(0, -0.08, 0.6))
    board(root, 3.2, 0.62, loc=(0.18, -0.16, -0.62), rot=(0, 17, 0))
    for x, z in ((-1.12, 0.6), (1.12, 0.6), (-1.12, -0.22)):
        ball(0.075, ink(rough=0.15), root, (x, -0.24, z), (1, 0.6, 1))


def cloud(root):
    """The cloud, and the code that is behind it."""

    def puff(X, Y, Z):
        d = ell(X, Y, Z, (-1.02, 0.05, -0.3), (0.78, 0.62, 0.7))
        d = smin(d, ell(X, Y, Z, (-0.32, 0.1, 0.32), (0.98, 0.72, 0.98)), 0.12)
        d = smin(d, ell(X, Y, Z, (0.72, 0.08, 0.08), (0.8, 0.66, 0.78)), 0.12)
        d = smin(d, ell(X, Y, Z, (1.24, 0.05, -0.42), (0.6, 0.56, 0.56)), 0.12)
        d = smin(d, box(X, Y, Z, (0.08, 0.05, -0.64), (1.62, 0.54, 0.34), 0.32), 0.12)
        return d

    field_mesh(puff, (-2, -0.9, -1.2), (2, 1.0, 1.5), 0.026, lilac(sss=0.12), root, (0, 0, 0.1))
    w, h = 0.44, 0.54
    lt = [
        (0, 0.03),
        (w, h),
        (w + 0.13, h - 0.16),
        (0.27, 0),
        (w + 0.13, -h + 0.16),
        (w, -h),
        (0, -0.03),
    ]
    plate([lt], 0.2, 0.06, violet(), root, (-1.04, -0.86, -0.2), res=8)
    plate([[(-x, y) for x, y in lt][::-1]], 0.2, 0.06, violet(), root, (1.04, -0.86, -0.2), res=8)
    plate(
        [[(-0.26, -0.6), (-0.05, -0.6), (0.26, 0.6), (0.05, 0.6)]],
        0.2,
        0.06,
        orange(),
        root,
        (0, -0.92, -0.2),
        res=8,
    )


def bug(root):
    """A bug in the package."""
    g = empty(root)
    field_mesh(
        lambda X, Y, Z: box(X, Y, Z, (0, 0, 0), (1.22, 1.0, 1.12), 0.16),
        (-1.35, -1.15, -1.25),
        (1.35, 1.15, 1.25),
        0.026,
        lilac(),
        g,
        (0, 0.3, -0.2),
    )
    slab(0.5, 2.26, 2.02, 0.05, mat(MID), parent=g, loc=(0, 0.3, -0.2), bevel=0.02)
    b = empty(root, loc=(0.06, -0.98, 0.02), rot=(0, 28, 0), scale=1.16)
    shell = orange(rough=0.24, coat=0.8)
    for s in (-1, 1):

        def wing(X, Y, Z, s=s):
            return smax(ell(X, Y, Z, (0, 0, -0.16), (0.62, 0.42, 0.82)), 0.018 - s * X, 0.03)

        field_mesh(wing, (-0.75, -0.5, -1.1), (0.75, 0.5, 0.75), 0.016, shell, b)
        for x, z, r in ((0.3, 0.16, 0.115), (0.35, -0.3, 0.13), (0.2, -0.66, 0.085)):
            y = -0.42 * math.sqrt(max(0, 1 - (x / 0.62) ** 2 - ((z + 0.16) / 0.82) ** 2))
            ball(r, ink(rough=0.2), b, (s * x, y, z), (1, 0.32, 1), (0, 0, s * 26))
        for (kx, kz), (fx, fz) in (
            ((0.78, 0.52), (1.0, 0.86)),
            ((0.86, -0.1), (1.16, -0.16)),
            ((0.78, -0.62), (0.98, -1.02)),
        ):
            z0 = kz * 0.55
            tube(
                [
                    (s * 0.4, -0.02, z0),
                    (s * kx * 0.86, -0.2, kz * 0.86),
                    (s * kx, -0.16, kz),
                    (s * fx, 0.14, fz),
                ],
                0.055,
                ink(rough=0.2),
                b,
            )
        tube(
            [(s * 0.1, -0.12, 0.92), (s * 0.2, -0.24, 1.16), (s * 0.42, -0.24, 1.32)],
            0.034,
            ink(rough=0.2),
            b,
        )
        ball(0.055, ink(rough=0.2), b, (s * 0.42, -0.24, 1.32))
    ball(0.34, ink(rough=0.18), b, (0, -0.04, 0.7), (1.05, 0.86, 0.86))
    for s in (-1, 1):
        ball(0.066, mat("#FFF3E6"), b, (s * 0.15, -0.29, 0.8), (1, 0.6, 1))


def skills(root):
    """The book that an agent learns from."""
    g = empty(root, rot=(0, -8, 0))
    cover = lilac(rough=0.4, coat=0.45)
    slab(2.1, 2.76, 0.12, 0.14, cover, parent=g, loc=(0.06, -0.38, 0), bevel=0.045, res=8)
    slab(2.1, 2.76, 0.12, 0.14, cover, parent=g, loc=(0.06, 0.38, 0), bevel=0.045, res=8)
    slab(
        1.94, 2.54, 0.66, 0.05, mat(PALE, rough=0.7, coat=0), parent=g, loc=(0.04, 0, 0), bevel=0.02
    )
    for i in range(6):
        slab(
            1.95,
            2.55,
            0.014,
            0.05,
            mat("#D9CBFA", rough=0.8, coat=0),
            parent=g,
            loc=(0.044, -0.27 + 0.108 * i, 0),
            bevel=0.004,
        )
    slab(0.36, 2.76, 0.9, 0.13, violet(), parent=g, loc=(-0.98, 0, 0), bevel=0.08, res=8)
    plate([sparkle(0.68, 0.13)], 0.14, 0.04, orange(), g, (0.16, -0.46, 0.22), res=8)
    plate([sparkle(0.22, 0.13)], 0.12, 0.025, violet(), g, (0.72, -0.45, 0.82), res=8)
    slab(1.06, 0.13, 0.04, 0.065, mat(MID), parent=g, loc=(0.16, -0.45, -0.76), bevel=0.012)
    slab(0.66, 0.13, 0.04, 0.065, mat(MID), parent=g, loc=(0.16, -0.45, -1.0), bevel=0.012)
    plate(
        [[(-0.15, 0.2), (-0.15, -0.72), (0, -0.56), (0.15, -0.72), (0.15, 0.2)]],
        0.05,
        0.015,
        orange(),
        g,
        (0.7, 0.02, -1.36),
    )


def camera(root):
    """A camera that records nothing."""
    g = empty(root, loc=(0.1, 0, 0.16), rot=(0, 0, 0))
    c = empty(g)
    c.rotation_euler = Vector((-0.5, -0.84, -0.17)).to_track_quat("Z", "Y").to_euler()
    lathe(
        [
            (0, -1.3),
            (0.5, -1.3),
            *arc(0.56, -1.16, 0.14, -90, 0, 6),
            (0.7, 0.86),
            *arc(0.6, 0.86, 0.1, 0, 90, 6),
            (0, 0.96),
        ],
        lilac(rough=0.35, coat=0.5),
        c,
    )
    lathe([(0, 0.9), (0.58, 0.9), (0.58, 1.0), (0, 1.0)], ink(rough=0.1, coat=1.0), c)
    lathe(
        [(0.36, 0.98), (0.44, 0.98), (0.44, 1.05), (0.36, 1.05), (0.36, 0.98)],
        mat(DEEP, rough=0.2),
        c,
    )
    t = empty(c, loc=(0, 0, 1.1), rot=(90, 0, 0))
    for a in (45, -45):
        slab(
            1.72,
            0.36,
            0.06,
            0.05,
            orange(),
            parent=t,
            rot=(0, a, 0),
            loc=(0, 0.02 if a > 0 else -0.05, 0),
            bevel=0.02,
        )

    def hood(X, Y, Z):
        d = np.abs(np.sqrt(X * X + Y * Y) - 0.83) - 0.06
        d = smax(d, np.abs(Z + 0.26) - 1.18, 0.05)
        up = np.array(c.rotation_euler.to_matrix().transposed() @ Vector((0, 0, 1)))
        return smax(d, 0.12 - (X * up[0] + Y * up[1]), 0.05)

    field_mesh(hood, (-1, -1, -1.5), (1, 1, 1.4), 0.02, violet(), c)
    tube(
        [(0.3, 0.3, 0.5), (0.45, 0.45, 1.0), (0.95, 0.6, 1.36), (1.5, 0.75, 1.4)], 0.15, violet(), g
    )
    lathe(
        [(0, 0), (0.52, 0), *arc(0.52, 0.07, 0.07, -90, 90, 6), (0, 0.14)],
        lilac(),
        g,
        loc=(1.62, 0.78, 1.4),
        rot=(0, -90, 0),
    )


def steps(root):
    """What an agent did, one step after the other, under a magnifying glass."""
    g = empty(root, loc=(-0.2, 0.3, 0.1), rot=(0, -5, 0))
    slab(2.3, 2.9, 0.18, 0.26, lilac(), parent=g, bevel=0.05, res=8)
    tube([(-0.62, -0.13, 0.9), (-0.62, -0.13, -0.9)], 0.035, mat(MID), g, kind="POLY")
    for i, w in enumerate((1.02, 0.8, 1.1, 0.7)):
        z, hot = 0.92 - 0.61 * i, i == 2
        ball(
            0.17 if hot else 0.14, orange() if hot else violet(), g, (-0.62, -0.13, z), (1, 0.55, 1)
        )
        slab(
            w,
            0.19,
            0.05,
            0.095,
            mat("#F9B27A") if hot else mat(MID),
            parent=g,
            loc=(-0.26 + w / 2, -0.11, z),
            bevel=0.015,
        )
    m = empty(root, loc=(0.02, -0.92, -0.16), rot=(0, -42, 0))
    rim = [
        (0.96 * math.cos(a), 0, 0.96 * math.sin(a))
        for a in np.linspace(0, 2 * math.pi, 96, endpoint=False)
    ]
    tube(rim, 0.115, ink(rough=0.16, coat=1.0), m, cyclic=True, kind="POLY")
    glass = mat("#FFFFFF", rough=0.02, coat=1.0)
    glass.node_tree.nodes["Principled BSDF"].inputs["Transmission Weight"].default_value = 1.0
    glass.node_tree.nodes["Principled BSDF"].inputs["IOR"].default_value = 1.02
    plate([circle(0.93)], 0.03, 0.01, glass, m)
    h = empty(m, loc=(0, 0, -1.04), rot=(180, 0, 0))
    lathe([(0, 0), (0.1, 0), (0.1, 0.24), (0, 0.24)], mat(MID, rough=0.25, coat=0.8), h)
    lathe(
        [
            (0, 0.2),
            (0.15, 0.2),
            (0.19, 0.3),
            (0.21, 1.1),
            *arc(0.12, 1.14, 0.09, 0, 90, 6),
            (0, 1.23),
        ],
        orange(),
        h,
    )


OBJECTS = {
    f.__name__: f
    for f in (
        agents,
        shadow,
        tools,
        models,
        plugs,
        badge,
        barrier,
        cloud,
        bug,
        skills,
        camera,
        steps,
    )
}
# turn (towards the camera's left or right), tilt, and the size on the sheet
POSE = {
    "agents": (-22, 0, 0.98),
    "shadow": (14, 0, 1.0),
    "tools": (24, 0, 0.98),
    "models": (-28, -14, 1.0),
    "plugs": (-10, 0, 0.8),
    "badge": (-20, 0, 0.94),
    "barrier": (24, 0, 0.98),
    "cloud": (-12, 0, 1.02),
    "bug": (26, 0, 0.98),
    "skills": (26, 0, 0.98),
    "camera": (0, 0, 1.0),
    "steps": (-18, 0, 0.98),
}


# ------------------------------------------------------------------ studio
def area(loc, size, power, color="#FFFFFF", target=(0, 0, 0), size_y=None):
    li = bpy.data.lights.new("a", "AREA")
    li.energy, li.size, li.color = power, size, srgb(color)[:3]
    if size_y:
        li.shape, li.size_y = "RECTANGLE", size_y
    ob = bpy.data.objects.new("a", li)
    bpy.context.scene.collection.objects.link(ob)
    ob.location = loc
    ob.rotation_euler = (Vector(target) - Vector(loc)).to_track_quat("-Z", "Y").to_euler()
    return ob


def studio(scene):
    scene.render.engine = "CYCLES"
    c = scene.cycles
    if os.environ.get("CPU"):  # The number of threads. Slower, and the pictures are the same.
        c.device, c.denoising_use_gpu = "CPU", False
        scene.render.threads_mode, scene.render.threads = "FIXED", int(os.environ["CPU"])
    else:
        pr = bpy.context.preferences.addons["cycles"].preferences
        pr.compute_device_type = "METAL"
        pr.get_devices()
        for d in pr.devices:
            d.use = d.type == "METAL"
        c.device = "GPU"
    c.samples, c.use_denoising, c.denoiser = SAMPLES, True, "OPENIMAGEDENOISE"
    c.max_bounces, c.diffuse_bounces, c.glossy_bounces = 8, 4, 4
    c.use_adaptive_sampling, c.adaptive_threshold = True, 0.02
    c.sample_clamp_indirect = 6
    scene.render.film_transparent = True
    scene.render.resolution_x = scene.render.resolution_y = SIZE
    scene.render.resolution_percentage = 100
    scene.render.image_settings.file_format = "PNG"
    scene.render.image_settings.color_mode = "RGBA"
    scene.view_settings.view_transform = "Khronos PBR Neutral"
    scene.view_settings.look = "None"
    scene.view_settings.exposure = 0.0
    w = bpy.data.worlds.new("w")
    scene.world = w
    w.use_nodes = True
    w.node_tree.nodes["Background"].inputs[0].default_value = srgb("#A08BD8")
    w.node_tree.nodes["Background"].inputs[1].default_value = 0.5
    area((-4.6, -6.0, 6.8), 3.6, 1250, "#FFFFFF")
    area((7.0, -1.6, 0.8), 1.0, 230, "#E6DBFF", size_y=6.0)
    area((3.6, 4.4, 5.0), 3.0, 900, "#C2ABF7")
    area((-5.4, 2.6, -0.6), 2.6, 260, "#FFC49A")
    cam = bpy.data.cameras.new("cam")
    cam.lens = 85
    co = bpy.data.objects.new("cam", cam)
    scene.collection.objects.link(co)
    co.location = (0, -13.4, 3.2)
    co.rotation_euler = (Vector((0, 0, 0)) - co.location).to_track_quat("-Z", "Y").to_euler()
    scene.camera = co


def catcher(scene):
    co = scene.camera
    back = Vector(co.location).normalized() * -WALL
    me = bpy.data.meshes.new("wall")
    me.from_pydata([(-20, -20, 0), (20, -20, 0), (20, 20, 0), (-20, 20, 0)], [], [(0, 1, 2, 3)])
    wall = bpy.data.objects.new("wall", me)
    scene.collection.objects.link(wall)
    wall.location, wall.rotation_euler = back, co.rotation_euler
    wall.is_shadow_catcher = True
    wall.visible_shadow = wall.visible_glossy = wall.visible_diffuse = False
    return wall


def main():
    os.makedirs(os.path.join(OUT, "raw"), exist_ok=True)
    for name in NAMES:
        t0 = time.time()
        bpy.ops.wm.read_factory_settings(use_empty=True)
        _mats.clear()
        scene = bpy.context.scene
        studio(scene)
        turn, tilt, size = POSE[name]
        name_out = name
        if TURN is not None:
            turn = float(TURN)
            name_out = f"{name}_{TURN}"
        root = empty(rot=(tilt, 0, turn), scale=size)
        OBJECTS[name](root)
        t1 = time.time()
        obj = os.path.join(OUT, "raw", name_out + ".png")
        shd = os.path.join(OUT, "raw", name_out + "_shadow.png")
        if not os.environ.get("ONLY_SHADOW"):
            scene.render.filepath = obj
            bpy.ops.render.render(write_still=True)
        wall = catcher(scene)
        for ob in scene.objects:
            if ob.type == "MESH" and ob is not wall:
                ob.visible_camera = False
        scene.render.resolution_x = scene.render.resolution_y = max(256, SIZE // 3)
        scene.cycles.samples = 24
        scene.render.filepath = shd
        bpy.ops.render.render(write_still=True)
        print(f"DONE {name:12s} build {t1 - t0:.1f}s render {time.time() - t1:.1f}s", flush=True)


main()
