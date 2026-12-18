"use client";
import { memo, useEffect, useRef, useState } from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import land from "../land.json";
// Country reference points from Google Public Data, not host coordinates.
// https://developers.google.com/public-data/docs/canonical/countries_csv
import positions from "./countries.json";

export type Pin = {
  country: string;
  indicator: string;
  published: string;
  n: number;
};
const names = new Intl.DisplayNames(["en"], { type: "region" });
const rad = Math.PI / 180;
function vector(lat: number, lon: number) {
  const c = Math.cos(lat * rad);
  return [
    c * Math.sin(lon * rad),
    Math.sin(lat * rad),
    c * Math.cos(lon * rad),
  ];
}
const surface = land.flatMap((bits, y) =>
  [...bits].flatMap((bit, x) =>
    bit === "1"
      ? [
          vector(
            90 - (180 * (y + 0.5)) / land.length,
            360 * ((x + 0.5) / bits.length - 0.5),
          ),
        ]
      : [],
  ),
);

function Globe({
  pins,
  open,
}: {
  pins: Pin[];
  open: (country: string) => void;
}) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const [selection, pick] = useState<string>("");
  const valid = pins.filter((p) => Object.hasOwn(positions, p.country));
  const current = valid.find((p) => p.country === selection) || valid[0];
  const index = valid.indexOf(current);
  const targets = useRef<{ x: number; y: number; code: string }[]>([]);
  const drag = useRef<{
    x: number;
    y: number;
    turn: number;
    tilt: number;
  } | null>(null);
  const view = useRef({ turn: 0, tilt: 0 });
  const render = useRef<() => void>(() => {});
  const focus = (code: string) => {
    const [lat, lon] = positions[code];
    view.current = { turn: lon, tilt: lat };
    pick(code);
    render.current();
  };
  useEffect(() => {
    const el = canvas.current;
    const ctx = el?.getContext("2d");
    if (!ctx || !current) return;
    let frame = 0;
    const draw = () => {
      frame = 0;
      const ratio = Math.min(2, window.devicePixelRatio || 1);
      const size = Math.round(el.clientWidth * ratio);
      if (!size) return;
      if (el.width !== size) el.width = el.height = size;
      ctx.setTransform(size / 200, 0, 0, size / 200, size / 2, size / 2);
      ctx.clearRect(-100, -100, 200, 200);
      const { turn, tilt } = view.current;
      const c = Math.cos(turn * rad),
        s = Math.sin(turn * rad),
        t = Math.cos(tilt * rad),
        u = Math.sin(tilt * rad);
      function project([x, y, z]: number[]) {
        const f = s * x + c * z;
        return [(x * c - z * s) * 92, (u * f - t * y) * 92, f * t + y * u];
      }
      function disc(x: number, y: number, r: number, color: string) {
        ctx.fillStyle = color;
        ctx.beginPath();
        ctx.arc(x, y, r, 0, Math.PI * 2);
        ctx.fill();
      }
      const wash = ctx.createRadialGradient(-30, -45, 5, 0, 0, 96);
      wash.addColorStop(0, "#1c3352");
      wash.addColorStop(0.85, "#0b1526");
      wash.addColorStop(1, "#132945");
      ctx.fillStyle = wash;
      ctx.beginPath();
      ctx.arc(0, 0, 93, 0, 2 * Math.PI);
      ctx.fill();
      ctx.lineWidth = 0.75;
      ctx.strokeStyle = "rgba(34, 211, 238, 0.35)";
      ctx.stroke();
      ctx.strokeStyle = "rgba(103, 232, 249, 0.14)";
      ctx.lineWidth = 0.6;
      for (let i = -180; i < 180; i += 30) {
        ctx.beginPath();
        let visible = false;
        for (let j = -180; j <= 180; j += 4) {
          const [x, y, z] = project(
            i < 0 ? vector(j / 2, i * 2) : vector(i - 90, j),
          );
          if (z > 0) {
            if (visible) ctx.lineTo(x, y);
            else ctx.moveTo(x, y);
          }
          visible = z > 0;
        }
        ctx.stroke();
      }
      for (const point of surface) {
        const [x, y, z] = project(point);
        if (z > 0) disc(x, y, 0.5 + z * 0.59, "#67e8f9");
      }
      targets.current = [];
      const ordered = pins
        .filter((p) => Object.hasOwn(positions, p.country))
        .reverse()
        .sort(
          (a, b) =>
            Number(a.country === current.country) -
            Number(b.country === current.country),
        );
      for (const p of ordered) {
        const [lat, lon] = positions[p.country];
        const [x, y, z] = project(vector(lat, lon));
        if (z < 0.09) continue;
        const active = p.country === current.country;
        disc(x, y, active ? 10 : 5, "rgba(34, 211, 238, 0.25)");
        disc(x, y, active ? 5 : 3, active ? "#22d3ee" : "#38bdf8");
        disc(x, y, active ? 2.4 : 1.2, "#ecfeff");
        targets.current.push({ x, y, code: p.country });
      }
    };
    render.current = () => {
      if (!frame) frame = requestAnimationFrame(draw);
    };
    const [lat, lon] = positions[current.country];
    view.current = { turn: lon, tilt: lat };
    const resize = new ResizeObserver(render.current);
    resize.observe(el);
    draw();
    return () => {
      resize.disconnect();
      cancelAnimationFrame(frame);
    };
  }, [pins, current?.country]);
  if (!current)
    return (
      <section className="ti-panel">
        <h2>Countries</h2>
        <p>No mapped listings available.</p>
      </section>
    );
  return (
    <section className="ti-panel ti-globe">
      <div className="ti-between">
        <h2>C2 locations</h2>
        <small>Country level</small>
      </div>
      <canvas
        ref={canvas}
        width="200"
        height="200"
        aria-label="Drag to rotate. Select a country marker or use the previous and next buttons."
        onPointerDown={(e) => {
          e.currentTarget.setPointerCapture(e.pointerId);
          drag.current = { x: e.clientX, y: e.clientY, ...view.current };
        }}
        onPointerMove={(e) => {
          const d = drag.current;
          if (!d) return;
          view.current = {
            turn: d.turn + d.x - e.clientX,
            tilt: Math.max(-85, Math.min(85, d.tilt + e.clientY - d.y)),
          };
          render.current();
        }}
        onPointerCancel={() => (drag.current = null)}
        onPointerUp={(e) => {
          const d = drag.current;
          drag.current = null;
          if (!d || Math.hypot(e.clientX - d.x, e.clientY - d.y) > 5) return;
          const b = e.currentTarget.getBoundingClientRect(),
            x = (200 * (e.clientX - b.left)) / b.width - 100,
            y = (200 * (e.clientY - b.top)) / b.height - 100;
          const dist = (p: { x: number; y: number }) =>
            Math.hypot(p.x - x, p.y - y);
          const near = targets.current
            .slice()
            .sort((a, b) => dist(a) - dist(b))[0];
          if (near && dist(near) < 10) focus(near.code);
        }}
      />
      <div className="ti-between">
        <button
          aria-label="Previous country"
          onClick={() =>
            focus(valid[(index + valid.length - 1) % valid.length].country)
          }
        >
          <ChevronLeft />
        </button>
        <button
          className="ti-pin"
          onClick={() => open(current.country)}
          title={"Latest listing · " + current.published}
        >
          <span>
            <i className={"ti-flag fi fi-" + current.country.toLowerCase()} />
            {names.of(current.country)}
          </span>
          <code>{current.indicator}</code>
        </button>
        <button
          aria-label="Next country"
          onClick={() => focus(valid[(index + 1) % valid.length].country)}
        >
          <ChevronRight />
        </button>
      </div>
    </section>
  );
}
export default memo(Globe);
