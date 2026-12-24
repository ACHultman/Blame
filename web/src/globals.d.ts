declare const __VERSION__: string;
declare const __COMMIT__: string;

declare module "*.txt" {
  const text: string;
  export default text;
}
