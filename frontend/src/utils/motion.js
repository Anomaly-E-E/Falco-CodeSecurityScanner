// true when main.jsx switched animations off (?static or reduced motion)
export function noMotion() {
  return document.documentElement.classList.contains('no-motion');
}
