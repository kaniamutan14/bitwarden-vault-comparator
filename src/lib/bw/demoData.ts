import sampleOld from '../../../examples/sample_export_old.json';
import sampleNew from '../../../examples/sample_export_new.json';

export const DEMO_OLD_NAME = 'sample_export_old.json';
export const DEMO_NEW_NAME = 'sample_export_new.json';

export function getDemoOldJson(): string {
  return JSON.stringify(sampleOld);
}

export function getDemoNewJson(): string {
  return JSON.stringify(sampleNew);
}
