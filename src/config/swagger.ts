import swaggerJsdoc from 'swagger-jsdoc';

const options = {
  definition: {
    openapi: '3.0.0',
    info: {
      title: '通用用户认证服务 API',
      version: '1.0.0',
      description: '供多个内部系统接入的用户认证服务，支持 JWT 认证、RBAC 权限控制、Token 刷新和吊销',
    },
    servers: [
      {
        url: 'http://localhost:3000/api',
        description: '开发服务器',
      },
    ],
    components: {
      securitySchemes: {
        bearerAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'JWT',
          description: 'JWT 认证，格式：Bearer {token}',
        },
      },
      schemas: {
        User: {
          type: 'object',
          properties: {
            id: { type: 'string', description: '用户ID' },
            username: { type: 'string', description: '用户名' },
            email: { type: 'string', description: '邮箱' },
            role: { type: 'string', enum: ['admin', 'editor', 'viewer'], description: '用户角色' },
            createdAt: { type: 'string', format: 'date-time', description: '创建时间' },
          },
        },
        ApiResponse: {
          type: 'object',
          properties: {
            code: { type: 'number', description: '状态码' },
            data: { type: ['object', 'array', 'null'], description: '返回数据' },
            message: { type: 'string', description: '响应消息' },
          },
        },
        LoginResponse: {
          type: 'object',
          properties: {
            accessToken: { type: 'string', description: '访问令牌（15分钟有效期）' },
            refreshToken: { type: 'string', description: '刷新令牌（7天有效期）' },
            user: { $ref: '#/components/schemas/User' },
          },
        },
      },
    },
  },
  apis: ['./src/routes/*.ts'],
};

export default swaggerJsdoc(options);
