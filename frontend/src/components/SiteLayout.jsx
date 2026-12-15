import React, { Suspense } from 'react';
import { Outlet } from 'react-router-dom';
import useScrollVars from '../hooks/useScrollVars';
import SiteHeader from './SiteHeader';
import SiteFooter from './SiteFooter';
import PageLoader from './PageLoader';

export default function SiteLayout() {
  useScrollVars();

  return (
    <div className="site">
      <div className="scroll-progress" aria-hidden="true" />
      <SiteHeader />
      <main className="site-main">
        {/* keeps the header on screen while a page chunk loads */}
        <Suspense fallback={<PageLoader />}>
          <Outlet />
        </Suspense>
      </main>
      <SiteFooter />
    </div>
  );
}
