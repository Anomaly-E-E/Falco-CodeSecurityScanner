import React from 'react';
import LoadingSpinner from './LoadingSpinner';

export default function PageLoader() {
  return (
    <div className="center-state" style={{ minHeight: '50vh' }}>
      <LoadingSpinner />
    </div>
  );
}
