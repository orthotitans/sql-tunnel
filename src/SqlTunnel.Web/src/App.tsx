import type { ApiOperationId } from './api/generated';
import { API_OPERATIONS } from './api/generated';

export function App() {
  const opCount = Object.keys(API_OPERATIONS).length as number;
  const statusOp: ApiOperationId = 'getStatus';
  return (
    <main>
      <h1>SQL Tunnel Management</h1>
      <p data-testid="contract-status">
        Contract loaded ({opCount} operations, primary: {statusOp}).
      </p>
    </main>
  );
}
