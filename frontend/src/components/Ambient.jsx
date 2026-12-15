import React from 'react';

// two soft shapes (blue and warm) behind everything so the glass panels have something to blur
export default function Ambient() {
  return (
    <div className="ambient" aria-hidden="true">
      <span />
      <span />
    </div>
  );
}
