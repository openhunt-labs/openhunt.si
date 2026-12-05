import Link from "next/link";

export default function NotFound() {
  return (
    <div className="mx-auto flex max-w-xl flex-col items-center px-6 py-24 text-center">
      <span className="label text-accent">Error 404</span>
      <h1 className="mt-3 text-[clamp(32px,5vw,48px)] leading-[1] font-extrabold tracking-[-0.05em]">Nothing here.</h1>
      <p className="mt-3 text-[15px] text-ink-3">And nothing was logged either. Try search (Ctrl K) or head home.</p>
      <Link href="/" className="btn btn-primary btn-lg mt-6">
        Back to OpenHunt
      </Link>
    </div>
  );
}
