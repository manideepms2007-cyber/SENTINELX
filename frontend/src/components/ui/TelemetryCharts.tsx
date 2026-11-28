export function HorizontalBreakdownBar({
  items,
}: {
  items: Array<{ label: string; count: number; color: string }>;
}) {
  const total = items.reduce((sum, item) => sum + item.count, 0);

  return (
    <div className="space-y-2.5">
      <div className="flex h-2.5 w-full overflow-hidden rounded bg-[#0A0D10] ring-1 ring-[#1F2833]">
        {total === 0 ? (
          <div className="h-full w-full bg-[#1B232D]" />
        ) : (
          items.map((item) =>
            item.count > 0 ? (
              <div
                key={item.label}
                style={{
                  width: `${(item.count / total) * 100}%`,
                  backgroundColor: item.color,
                }}
                title={`${item.label}: ${item.count}`}
              />
            ) : null,
          )
        )}
      </div>
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
        {items.map((item) => (
          <div
            key={item.label}
            className="flex items-center justify-between rounded border border-[#1F2833] bg-[#10151B] px-2 py-1"
          >
            <span className="flex items-center gap-1.5 text-[10px] text-[#9FB0C0]">
              <span
                className="h-2 w-2 rounded-full"
                style={{ backgroundColor: item.color }}
              />
              {item.label}
            </span>
            <span className="font-mono text-[11px] font-semibold text-[#E6EDF3]">
              {item.count}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function SparklineTrendSvg({
  points,
  strokeColor = '#A3E635',
  label,
}: {
  points: number[];
  strokeColor?: string;
  label: string;
}) {
  const safe = points.length >= 2 ? points : [points[0] ?? 0, points[0] ?? 0];
  const minVal = Math.min(...safe, 0);
  const maxVal = Math.max(...safe, 100);
  const range = Math.max(maxVal - minVal, 1);
  const width = 320;
  const height = 74;

  const coords = safe.map((value, idx) => {
    const x = (idx / (safe.length - 1)) * (width - 12) + 6;
    const y = height - 8 - ((value - minVal) / range) * (height - 16);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });

  return (
    <div className="rounded border border-[#1F2833] bg-[#0A0D10] p-2.5">
      <div className="mb-1 flex items-center justify-between text-[10px] text-[#8B98A5]">
        <span>{label}</span>
        <span className="font-mono text-[#E6EDF3]">Latest: {safe[safe.length - 1]}</span>
      </div>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="h-16 w-full"
        role="img"
        aria-label={label}
      >
        <line x1="0" y1={height / 2} x2={width} y2={height / 2} stroke="#1F2833" strokeDasharray="3 3" />
        <polyline
          fill="none"
          stroke={strokeColor}
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
          points={coords.join(' ')}
        />
      </svg>
    </div>
  );
}
