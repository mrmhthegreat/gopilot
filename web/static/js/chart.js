// GoPilot - Simple Canvas Chart
// Lightweight chart renderer for metrics (CPU, RAM, disk, network).
// No external dependencies — uses HTML5 Canvas.

(function() {
  'use strict';

  class MetricChart {
    constructor(canvas, options) {
      this.canvas = canvas;
      this.ctx = canvas.getContext('2d');
      this.options = Object.assign({
        color: '#0ea5e9',
        bgColor: 'rgba(14,165,233,0.1)',
        gridColor: '#334155',
        textColor: '#64748b',
        maxPoints: 60,
        min: 0,
        max: 100,
        label: '',
        unit: '%',
      }, options || {});
      this.data = [];
      this.resize();
      window.addEventListener('resize', () => this.resize());
    }

    resize() {
      const dpr = window.devicePixelRatio || 1;
      const rect = this.canvas.getBoundingClientRect();
      this.canvas.width = rect.width * dpr;
      this.canvas.height = rect.height * dpr;
      this.ctx.scale(dpr, dpr);
      this.width = rect.width;
      this.height = rect.height;
      this.draw();
    }

    push(value) {
      this.data.push(value);
      if (this.data.length > this.options.maxPoints) {
        this.data.shift();
      }
      this.draw();
    }

    setData(data) {
      this.data = data.slice(-this.options.maxPoints);
      this.draw();
    }

    draw() {
      const ctx = this.ctx;
      const w = this.width;
      const h = this.height;
      const pad = { top: 10, right: 10, bottom: 20, left: 35 };
      const cw = w - pad.left - pad.right;
      const ch = h - pad.top - pad.bottom;

      ctx.clearRect(0, 0, w, h);

      // Grid lines.
      ctx.strokeStyle = this.options.gridColor;
      ctx.lineWidth = 0.5;
      ctx.font = '10px system-ui';
      ctx.fillStyle = this.options.textColor;
      for (let i = 0; i <= 4; i++) {
        const y = pad.top + (ch / 4) * i;
        ctx.beginPath();
        ctx.moveTo(pad.left, y);
        ctx.lineTo(w - pad.right, y);
        ctx.stroke();
        const val = this.options.max - ((this.options.max - this.options.min) / 4) * i;
        ctx.textAlign = 'right';
        ctx.fillText(val.toFixed(0) + this.options.unit, pad.left - 4, y + 3);
      }

      // Label.
      if (this.options.label) {
        ctx.textAlign = 'left';
        ctx.fillStyle = this.options.textColor;
        ctx.fillText(this.options.label, pad.left, pad.top - 2);
      }

      // Data line.
      if (this.data.length < 2) return;
      const step = cw / (this.options.maxPoints - 1);
      const valToY = (v) => {
        const pct = (v - this.options.min) / (this.options.max - this.options.min);
        return pad.top + ch - pct * ch;
      };

      // Fill area.
      ctx.beginPath();
      ctx.moveTo(pad.left, pad.top + ch);
      for (let i = 0; i < this.data.length; i++) {
        const x = pad.left + i * step;
        const y = valToY(this.data[i]);
        ctx.lineTo(x, y);
      }
      ctx.lineTo(pad.left + (this.data.length - 1) * step, pad.top + ch);
      ctx.closePath();
      ctx.fillStyle = this.options.bgColor;
      ctx.fill();

      // Line.
      ctx.beginPath();
      ctx.strokeStyle = this.options.color;
      ctx.lineWidth = 2;
      for (let i = 0; i < this.data.length; i++) {
        const x = pad.left + i * step;
        const y = valToY(this.data[i]);
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.stroke();

      // Current value.
      if (this.data.length > 0) {
        const last = this.data[this.data.length - 1];
        ctx.fillStyle = this.options.color;
        ctx.textAlign = 'right';
        ctx.font = 'bold 11px system-ui';
        ctx.fillText(last.toFixed(1) + this.options.unit, w - pad.right, pad.top + 10);
      }
    }
  }

  window.MetricChart = MetricChart;
})();
