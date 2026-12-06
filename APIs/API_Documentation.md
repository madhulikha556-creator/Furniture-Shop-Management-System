Furniture Shop Management System

API Documentation

1. Introduction

The Furniture Shop Management System uses REST APIs developed with Express.js and TypeScript to connect the frontend application with the backend database operations.

2. Technologies Used

- Node.js
- Express.js
- TypeScript
- REST API
- JSON
- Database module

3. APIs Developed

Module| HTTP Method| Endpoint| Description
Authentication| POST| "/api/auth/login"| User login
Authentication| POST| "/api/auth/logout"| User logout
Authentication| GET| "/api/auth/me"| Get logged-in user
Dashboard| GET| "/api/dashboard"| Retrieve dashboard summary
Furniture| GET| "/api/furniture"| View furniture
Furniture| POST| "/api/furniture"| Add furniture
Furniture| PUT| "/api/furniture/:id"| Update furniture
Furniture| DELETE| "/api/furniture/:id"| Delete furniture
Inventory| GET| "/api/inventory"| View inventory
Inventory| PATCH| "/api/inventory/:furnitureId"| Adjust stock
Customers| GET| "/api/customers"| View customers
Customers| POST| "/api/customers"| Add customer
Customers| PUT| "/api/customers/:id"| Update customer
Customers| DELETE| "/api/customers/:id"| Delete customer
Orders| GET| "/api/orders"| View orders
Orders| POST| "/api/orders"| Place an order
Billing| GET| "/api/bills"| View bills
User Management| GET| "/api/users"| View users
User Management| POST| "/api/users"| Create user
User Management| DELETE| "/api/users/:id"| Delete user
Backup| GET| "/api/backup"| Export backup
Backup| POST| "/api/backup/restore"| Restore backup

4. Authentication and Authorization

The application uses token-based authentication and HTTP cookies to manage user sessions.

Role-based access is provided for:

- Admin
- Shop Owner
- Inventory Manager
- Sales Staff

5. Error Handling

The APIs return appropriate HTTP status codes, including:

- 200 – Successful request
- 201 – Resource created
- 400 – Invalid request
- 401 – Unauthorized access
- 403 – Forbidden access

6. Conclusion

The developed REST APIs provide communication between the frontend and backend and support authentication, furniture management, inventory management, customer management, orders, billing, user management and data backup.
